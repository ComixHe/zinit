// SPDX-FileCopyrightText: 2026 YuMing He <ComixHe1895@outlook.com>
//
// SPDX-License-Identifier: MIT

//! Minimal descriptor sink: classification, best-effort normal writes and the
//! async-signal-safe fatal write. It owns no logger policy and knows nothing
//! about crashes; callers inject a snapshot where needed.

const std = @import("std");
const io = @import("io.zig");
const checks = @import("checks.zig");

const Kind = enum(u8) {
    stream = 0,
    /// Pipes, FIFOs and ttys: one attempt.
    write_once = 1,
    socket = 2,
};

const kind_stream: u8 = @backingInt(Kind.stream);
const kind_write_once: u8 = @backingInt(Kind.write_once);
const kind_socket: u8 = @backingInt(Kind.socket);

pub const WriteResult = enum {
    complete,
    /// No bytes accepted: another event may use the same sink later.
    dropped,
    /// The sink failed or may contain a partial line. Disable it before the
    /// next event so the next prefix cannot be appended to an unfinished line.
    failed,
};

pub const Sink = struct {
    fd: std.os.linux.fd_t = -1,
    kind: u8 = kind_stream,
    /// Only a duplicated fatal sink is owned, caller descriptors are borrowed.
    owned: bool = false,

    pub fn init(sink_fd: std.os.linux.fd_t) Sink {
        if (sink_fd < 0) return .{};
        return .{ .fd = sink_fd, .kind = @backingInt(classify(sink_fd)) };
    }

    /// Copy the descriptor with CLOEXEC so a fatal owner is independent of the
    /// original logger's lifetime.
    pub fn duplicate(self: Sink) ?Sink {
        if (self.fd < 0) return null;

        const rc = std.os.linux.fcntl(
            self.fd,
            std.os.linux.F.DUPFD_CLOEXEC,
            3,
        );

        if (io.syscallErrno(rc) != .SUCCESS) {
            @branchHint(.unlikely);
            return null;
        }

        return .{
            .fd = @intCast(rc),
            .kind = self.kind,
            .owned = true,
        };
    }

    pub fn deinit(self: *Sink) void {
        if (self.owned) io.closeQuietly(self.fd);
        self.* = .{};
    }

    pub fn isTty(self: Sink) bool {
        return self.fd >= 0 and io.isTty(self.fd);
    }

    pub fn isValid(self: Sink) bool {
        return self.fd >= 0;
    }

    fn writable(self: Sink) bool {
        if (self.kind == kind_socket or self.kind == kind_stream) return true;

        var fds = [_]std.os.linux.pollfd{.{
            .fd = self.fd,
            .events = std.os.linux.POLL.OUT,
            .revents = 0,
        }};
        const rc = std.os.linux.poll(&fds, 1, 0);
        if (io.syscallErrno(rc) != .SUCCESS) return false;

        return (fds[0].revents & (std.os.linux.POLL.OUT | std.os.linux.POLL.ERR |
            std.os.linux.POLL.HUP | std.os.linux.POLL.NVAL)) != 0;
    }

    pub fn writeBestEffort(self: Sink, bytes: []const u8) WriteResult {
        if (self.fd < 0) return .dropped;
        if (self.kind == kind_stream) {
            var offset: usize = 0;
            var quota: i8 = 3;
            while (offset < bytes.len) {
                switch (io.writeAll(self.fd, bytes[offset..])) {
                    .complete => return .complete,
                    .incomplete => |result| {
                        offset += result.written;

                        if (result.errno == .INTR and quota > 0) {
                            quota -= 1;
                            continue;
                        }

                        return if (offset == 0) .dropped else .failed;
                    },
                }
            }

            return .complete;
        }

        if (!self.writable()) return .dropped;

        const rc = if (self.kind == kind_socket)
            std.os.linux.sendto(
                self.fd,
                bytes.ptr,
                bytes.len,
                std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.NOSIGNAL,
                null,
                0,
            )
        else
            std.os.linux.write(self.fd, bytes.ptr, bytes.len);

        return switch (io.syscallErrno(rc)) {
            .SUCCESS => blk: {
                checks.check(rc <= bytes.len, "sink: sink accepted more bytes than requested");
                break :blk if (rc == bytes.len) .complete else .failed;
            },
            .INTR, .AGAIN => .dropped,
            else => .failed,
        };
    }

    /// Async-signal-safe, diagnostic-only attempt on this already prepared
    /// sink.
    pub fn writeFatal(self: Sink, iov: []const std.posix.iovec_const) void {
        if (self.fd < 0) return;
        if (self.kind == kind_socket) {
            const message: std.os.linux.msghdr_const = .{
                .name = null,
                .namelen = 0,
                .iov = iov.ptr,
                .iovlen = iov.len,
                .control = null,
                .controllen = 0,
                .flags = 0,
            };

            _ = std.os.linux.sendmsg(
                self.fd,
                &message,
                std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.NOSIGNAL,
            );
        } else if (self.writable()) {
            // No retry, including EINTR/EAGAIN: exit takes priority over
            // diagnostics.
            _ = std.os.linux.writev(self.fd, iov.ptr, iov.len);
        }
    }
};

fn classify(fd: std.os.linux.fd_t) Kind {
    var socket_type: i32 = 0;
    var socket_len: std.os.linux.socklen_t = @sizeOf(i32);
    if (io.syscallErrno(std.os.linux.getsockopt(
        fd,
        std.os.linux.SOL.SOCKET,
        std.os.linux.SO.TYPE,
        std.mem.asBytes(&socket_type).ptr,
        &socket_len,
    )) == .SUCCESS) return .socket;

    if (io.syscallErrno(std.os.linux.lseek(fd, 0, std.os.linux.SEEK.CUR)) == .SUCCESS)
        return .stream;

    return .write_once;
}
