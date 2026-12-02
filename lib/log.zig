// SPDX-FileCopyrightText: 2026 YuMing He <ComixHe1895@outlook.com>
//
// SPDX-License-Identifier: MIT

//! Minimal logger: no allocation, no `std.log`, one mutable global for sink and level.

const std = @import("std");
const builtin = @import("builtin");
const fmt = @import("fmt.zig");
const Sink = @import("sink.zig").Sink;
const wait = @import("wait.zig");
const WaitStatus = wait.WaitStatus;
const config = @import("config");

var state: State = .{};

pub const default_level: std.log.Level = @fromBackingInt(@min(
    @backingInt(config.default_log_level),
    @backingInt(config.max_log_level),
));

const State = struct {
    sink: Sink = .{},
    level: std.log.Level = if (builtin.is_test) .warn else default_level,
    color: bool = false,
};

pub fn init(s: Sink) error{AlreadyInitialized}!void {
    if (state.sink.isValid()) {
        @branchHint(.unlikely);
        return error.AlreadyInitialized;
    }

    state = .{
        .sink = s,
        .level = state.level,
        .color = s.isTty(),
    };
}

pub fn deinit() void {
    state.sink.deinit();
    state = .{ .level = state.level };
}

pub fn setRuntimeLevel(level: std.log.Level) void {
    state.level = level;
}

fn dropped(level: std.log.Level) bool {
    return @backingInt(level) > @backingInt(state.level);
}

fn aboveCeiling(comptime level: std.log.Level) bool {
    return @backingInt(level) > @backingInt(config.max_log_level);
}

inline fn emit(level: std.log.Level, message: fmt.Message) void {
    emitParts(level, message.text, message.values);
}

fn emitParts(level: std.log.Level, text: []const u8, values: @FieldType(fmt.Message, "values")) void {
    if (!state.sink.isValid()) return;

    const prefix: []const u8 = if (state.color) switch (level) {
        .err => "\x1b[31m[zinit] ERROR:\x1b[0m ",
        .warn => "\x1b[33m[zinit] WARN:\x1b[0m ",
        .info => "\x1b[32m[zinit] INFO:\x1b[0m ",
        .debug => "\x1b[36m[zinit] DEBUG:\x1b[0m ",
    } else switch (level) {
        .err => "[zinit] ERROR: ",
        .warn => "[zinit] WARN: ",
        .info => "[zinit] INFO: ",
        .debug => "[zinit] DEBUG: ",
    };

    var buf: [512]u8 = undefined;

    const at = fmt.appendBytes(buf[0 .. buf.len - 1], 0, prefix);
    const remaining = buf[at .. buf.len - 1];
    const message: fmt.Message = .{ .text = text, .values = values };
    const length = at + message.render(remaining).len;
    buf[length] = '\n';

    switch (state.sink.writeBestEffort(buf[0 .. length + 1])) {
        .complete, .dropped => {},
        .failed => deinit(),
    }
}

fn write(comptime level: std.log.Level, comptime format: []const u8, args: anytype) void {
    if (comptime aboveCeiling(level)) return;

    if (dropped(level)) return;

    // A literal needs no formatting buffer, and a single `{s}` is already the
    // text `emit` wants. Both are common enough to be worth the direct path.
    if (comptime @typeInfo(@TypeOf(args)).@"struct".field_names.len == 0) {
        emit(level, .literal(format));
        return;
    }

    if (comptime std.mem.eql(u8, format, "{s}")) {
        emit(level, .literal(args[0]));
        return;
    }

    emitFormatted(level, format, args);
}

fn emitFormatted(level: std.log.Level, comptime format: []const u8, args: anytype) void {
    const prepared = fmt.prepare(format, args);
    emit(level, prepared.message());
}

pub fn err(comptime format: []const u8, args: anytype) void {
    write(.err, format, args);
}

pub fn warn(comptime format: []const u8, args: anytype) void {
    write(.warn, format, args);
}

pub fn debug(comptime format: []const u8, args: anytype) void {
    write(.debug, format, args);
}

pub const Role = enum { main, orphaned };

fn exitLevel(status: WaitStatus, role: Role) std.log.Level {
    if (role == .main) return .info;

    return switch (status.class()) {
        .exited => if (status.exitCode() == 0) .debug else .info,
        else => .info,
    };
}

pub fn processExited(pid: std.os.linux.pid_t, status: WaitStatus, role: Role) void {
    if (comptime aboveCeiling(.info)) return;

    const level = exitLevel(status, role);
    if (dropped(level)) return;

    var buf: [128]u8 = undefined;
    var at: usize = 0;
    const what: []const u8 = switch (role) {
        .main => "child process",
        .orphaned => "orphaned process",
    };

    at = fmt.appendBytes(&buf, at, what);
    at = fmt.appendBytes(&buf, at, " ");
    at = fmt.appendInt(&buf, at, @intCast(pid), .dec);
    at = fmt.appendBytes(&buf, at, " exited with ");
    const class = status.class();

    if (class == .unknown) {
        at = fmt.appendBytes(&buf, at, "unknown status");
    } else {
        at = fmt.appendBytes(&buf, at, if (class == .exited) "code " else "signal ");
        const value = if (class == .exited) status.exitCode() else status.signalNumber();
        at = fmt.appendInt(&buf, at, value, .dec);
        at = fmt.appendBytes(&buf, at, ".");
    }

    emit(level, .literal(buf[0..at]));
}
