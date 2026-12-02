// SPDX-FileCopyrightText: 2026 YuMing He <ComixHe1895@outlook.com>
//
// SPDX-License-Identifier: MIT

//! Minimal fault reporter for builds without `std.debug`'s crash handler.
//!
//! It writes one line and exits with 70.
//! The address is symbolized offline against the matching `.dbg`,
//! so the ReleaseSmall binary stays small: no DWARF, no unwind tables,
//! no symbol table.
//!
//! A static binary has no dynamic linker or libc, so `dl_iterate_phdr` and
//! `dladdr` are unavailable, the load bias comes from the auxiliary vector.

const std = @import("std");
const fmt = @import("fmt.zig");
const Sink = @import("sink.zig").Sink;
const checks = @import("checks.zig");

/// A stack overflow faults on the exhausted stack, so the handler needs its own.
/// It lives in `.bss` and costs no file size, `max(SIGSTKSZ, 16 KiB)` leaves
/// room for the kernel's signal frame and the handler's frames.
/// New locals or callees on the fault path share this budget, so keep it small.
const alt_stack_size = @max(std.os.linux.SIGSTKSZ, 16 * 1024);

/// The kernel aligns the stack pointer when it builds the signal frame, so no
/// explicit alignment is needed, see `sigaltstack(2)`.
var alt_stack: [alt_stack_size]u8 = undefined;

comptime {
    checks.comptimeCheck(
        alt_stack_size >= std.os.linux.MINSIGSTKSZ,
        "crash: alternate stack below the kernel minimum",
    );
}

/// The exit status for an internal fatal failure: `EX_SOFTWARE`
const fatal_exit_code: u8 = 70;

pub const Phase = enum { startup, spawn, supervise, shutdown };

var phase: Phase = .startup;

pub fn setPhase(value: Phase) void {
    phase = value;
}

/// Fault-path state snapshotted at install time. `image_end == 0` means no bias
/// is available (non-PIE, or detection failed), the PIE path then avoids
/// claiming a link-time address.
const CrashContext = struct {
    image_base: usize = 0,
    image_end: usize = 0,
    fatal: Sink = .{},
};

var crash_context: CrashContext = .{};

/// Installs handlers only for the terminating fault signals.
/// Forwarded signals are left blocked for the supervisor's
/// signalfd and keep their default disposition.
pub fn install(comptime pie: bool, fatal: Sink) ?std.os.linux.E {
    crash_context.fatal = fatal;

    var stack: std.os.linux.stack_t = .{
        .sp = @ptrCast(&alt_stack),
        .flags = 0,
        .size = alt_stack.len,
    };

    const stack_errno = std.os.linux.errno(std.os.linux.sigaltstack(&stack, null));
    if (stack_errno != .SUCCESS) return stack_errno;

    const action: std.os.linux.Sigaction = .{
        .handler = .{ .sigaction = Handler(pie).handle },
        .mask = std.os.linux.sigfillset(),
        .flags = std.os.linux.SA.SIGINFO | std.os.linux.SA.ONSTACK,
    };

    for ([_]std.os.linux.SIG{ .SEGV, .BUS, .ILL, .FPE }) |sig| {
        const action_errno = std.os.linux.errno(std.os.linux.sigaction(sig, &action, null));
        if (action_errno != .SUCCESS) return action_errno;
    }

    if (comptime pie) {
        if (detectLoadBias()) |range| {
            crash_context.image_base = range.base;
            crash_context.image_end = range.end;
        }
    }

    return null;
}

/// `AT_ENTRY` is relocated at load time, `e_entry` is the link-time value, so
/// their difference is the load bias.
/// `ET_EXEC` is loaded at its link-time addresses and needs no bias.
///
/// The ELF header is at the base of the page containing `AT_PHDR`, its
/// `e_phoff` must point back at `phdr`.
const Image = struct {
    /// Runtime address minus link-time address for the main image.
    base: usize,
    /// One past the highest `PT_LOAD` segment, bounds the main-image PC check.
    end: usize,
};

const ImageStatus = enum { unknown, inside, external };

inline fn imageStatus(pc: usize, base: usize, end: usize) ImageStatus {
    if (end == 0) return .unknown;
    if (pc >= base and pc < end) return .inside;
    return .external;
}

const NativeElf = switch (@sizeOf(usize)) {
    4 => std.elf.Elf32,
    8 => std.elf.Elf64,
    else => @compileError("crash: unsupported ELF class"),
};

/// Best-effort, install-time only.
fn detectLoadBias() ?Image {
    const phdr = std.os.linux.getauxval(std.elf.AT.PHDR);
    const entry = std.os.linux.getauxval(std.elf.AT.ENTRY);
    const page_size = std.os.linux.getauxval(std.elf.AT.PAGESZ);
    if (phdr == 0 or entry == 0 or page_size == 0) return null;
    if (!std.math.isPowerOfTwo(page_size)) return null;

    // The header is at the base of the page that holds AT_PHDR, its e_phoff
    // must point back at phdr.
    const page = phdr & ~(page_size - 1);
    const ehdr: *const NativeElf.Ehdr = @ptrFromInt(page);
    if (!std.mem.eql(u8, &ehdr.ident.magic, "\x7fELF")) return null;
    if (ehdr.phoff != phdr - page) return null;
    if (ehdr.type != .DYN) return null;

    const entry_addr = std.math.cast(usize, ehdr.entry) orelse return null;
    if (entry < entry_addr) return null;
    const bias = entry - entry_addr;

    if (bias & @as(usize, @intCast(page_size - 1)) != 0) return null;

    // A fault in the VDSO or another mapping must not be reported as a
    // main-image address, bound the range by the highest PT_LOAD end.
    var loaded_end: u64 = 0;
    const phnum = std.os.linux.getauxval(std.elf.AT.PHNUM);
    const phent = std.os.linux.getauxval(std.elf.AT.PHENT);
    if (phnum != 0 and phent >= @sizeOf(NativeElf.Phdr)) {
        for (0..phnum) |i| {
            const ph: *const NativeElf.Phdr = @ptrFromInt(phdr + i * phent);
            if (ph.type == .LOAD)
                loaded_end = @max(loaded_end, @as(u64, ph.vaddr) +| @as(u64, ph.memsz));
        }
    }

    const size = std.math.cast(usize, loaded_end) orelse return null;
    // Without a usable PT_LOAD range we cannot tell whether a PC belongs to
    // this image, report it as unknown instead of guessing.
    if (size == 0) return null;
    return .{ .base = bias, .end = bias +| size };
}

fn Handler(comptime pie: bool) type {
    return struct {
        /// Async-signal-safe: fixed-buffer formatting only, no allocation or locks.
        fn handle(
            sig: std.os.linux.SIG,
            info: *const std.os.linux.siginfo_t,
            ctx: ?*anyopaque,
        ) callconv(.c) void {
            const pc = if (ctx) |raw|
                if (std.debug.cpu_context.fromPosixSignalContext(raw)) |context|
                    context.getPc()
                else
                    0
            else
                0;

            // A positive code is a kernel fault code, otherwise the signal came
            // from kill/raise and the `sigfault` view is not valid.
            const addr: usize = if (info.code > 0)
                @intFromPtr(info.fields.sigfault.addr)
            else
                0;

            if (comptime pie) {
                const base = crash_context.image_base;
                switch (imageStatus(pc, base, crash_context.image_end)) {
                    .unknown => report(.pie_unknown, sig, pc, info.code, addr, 0),
                    .inside => report(.pie_known, sig, pc, info.code, addr, base),
                    // A fault in the VDSO or another mapping: keep the runtime
                    // PC and bias, but do not claim a link-time address.
                    .external => report(.pie_external, sig, pc, info.code, addr, base),
                }
            } else {
                report(.exec, sig, pc, info.code, addr, 0);
            }
        }
    };
}

inline fn appendCode(buf: []u8, at: usize, code: i32) usize {
    if (code < 0) {
        const next = fmt.appendBytes(buf, at, "-");
        return fmt.appendInt(buf, next, @abs(@as(i64, code)), .dec);
    }

    return fmt.appendInt(buf, at, @intCast(code), .dec);
}

const ReportKind = enum {
    /// Non-PIE: the PC is already a link-time address.
    exec,
    /// PIE with a known load bias and a PC inside the main image.
    pie_known,
    /// PIE with a known bias, but a PC outside the main image (another
    /// mapping, or a wild address).
    pie_external,
    /// PIE whose load bias is unavailable, `pc` is still a runtime address.
    pie_unknown,
};

fn reportFormat(comptime kind: ReportKind) []const u8 {
    return switch (kind) {
        .exec =>
        \\zinit: fatal signal {d} phase={s} code={s} addr=0x{x} at 0x{x}
        \\
        ,
        .pie_known =>
        \\zinit: fatal signal {d} phase={s} code={s} addr=0x{x} pc=0x{x} load_bias=0x{x} elf_pc=0x{x}
        \\
        ,
        .pie_external =>
        \\zinit: fatal signal {d} phase={s} code={s} addr=0x{x} pc=0x{x} load_bias=0x{x} external
        \\
        ,
        .pie_unknown =>
        \\zinit: fatal signal {d} phase={s} code={s} addr=0x{x} pc=0x{x} bias=unknown
        \\
        ,
    };
}

const code_text_size = std.fmt.count("{d}", .{std.math.minInt(i32)});

fn reportSizeMax(comptime kind: ReportKind) usize {
    const phase_longest = comptime blk: {
        var longest: []const u8 = "";
        for (@typeInfo(Phase).@"enum".field_names) |name| {
            if (name.len > longest.len) longest = name;
        }

        break :blk longest;
    };

    const code_longest = std.fmt.comptimePrint("{d}", .{std.math.minInt(i32)});
    const address_max = std.math.maxInt(usize);
    const signal_max = std.os.linux.NSIG - 1;
    return switch (kind) {
        .exec => std.fmt.count(reportFormat(.exec), .{
            signal_max, phase_longest, code_longest, address_max, address_max,
        }),
        .pie_known => std.fmt.count(reportFormat(.pie_known), .{
            signal_max, phase_longest, code_longest, address_max, address_max, address_max, address_max,
        }),
        .pie_external => std.fmt.count(reportFormat(.pie_external), .{
            signal_max, phase_longest, code_longest, address_max, address_max, address_max,
        }),
        .pie_unknown => std.fmt.count(reportFormat(.pie_unknown), .{
            signal_max, phase_longest, code_longest, address_max, address_max,
        }),
    };
}

const report_buffer_size = blk: {
    var max: usize = 0;
    for (std.enums.values(ReportKind)) |kind| max = @max(max, reportSizeMax(kind));
    break :blk max;
};

fn report(
    comptime kind: ReportKind,
    sig: std.os.linux.SIG,
    pc: usize,
    code: i32,
    addr: usize,
    bias: usize,
) noreturn {
    var code_buf: [code_text_size]u8 = undefined;
    const code_text = code_buf[0..appendCode(&code_buf, 0, code)];
    var buf: [report_buffer_size]u8 = undefined;

    const text = switch (kind) {
        .exec => fmt.bufPrint(&buf, reportFormat(.exec), .{
            @backingInt(sig), @tagName(phase), code_text, addr, pc,
        }),
        .pie_known => fmt.bufPrint(&buf, reportFormat(.pie_known), .{
            @backingInt(sig), @tagName(phase), code_text, addr, pc, bias, pc -| bias,
        }),
        .pie_external => fmt.bufPrint(&buf, reportFormat(.pie_external), .{
            @backingInt(sig), @tagName(phase), code_text, addr, pc, bias,
        }),
        .pie_unknown => fmt.bufPrint(&buf, reportFormat(.pie_unknown), .{
            @backingInt(sig), @tagName(phase), code_text, addr, pc,
        }),
    };

    const iov = [_]std.posix.iovec_const{.{ .base = text.ptr, .len = text.len }};
    writeCrashAndExit(crash_context.fatal, &iov);
}

fn writeCrashAndExit(fatal: Sink, iov: []const std.posix.iovec_const) noreturn {
    if (fatal.isValid()) fatal.writeFatal(iov);
    std.os.linux.exit_group(fatal_exit_code);
}

pub fn writeAndExit(fallback: Sink, prefix: []const u8, msg: []const u8, suffix: []const u8) noreturn {
    // Panic may occur before the supervision mask is installed. A broken
    // pipe must not replace EX_SOFTWARE with SIGPIPE's termination status.
    const blocked = comptime std.os.linux.sigfillset();
    _ = std.os.linux.sigprocmask(std.os.linux.SIG.BLOCK, &blocked, null);

    const iov = [_]std.posix.iovec_const{
        .{ .base = prefix.ptr, .len = prefix.len },
        .{ .base = msg.ptr, .len = msg.len },
        .{ .base = suffix.ptr, .len = suffix.len },
    };

    const fatal = if (crash_context.fatal.isValid()) crash_context.fatal else fallback;
    writeCrashAndExit(fatal, &iov);
}

test "image status only accepts a confirmed main-image PC" {
    try std.testing.expectEqual(ImageStatus.unknown, imageStatus(0x3000, 0x1000, 0));
    try std.testing.expectEqual(ImageStatus.inside, imageStatus(0x1000, 0x1000, 0x2000));
    try std.testing.expectEqual(ImageStatus.inside, imageStatus(0x1fff, 0x1000, 0x2000));
    try std.testing.expectEqual(ImageStatus.external, imageStatus(0x2000, 0x1000, 0x2000));
    try std.testing.expectEqual(ImageStatus.external, imageStatus(0x0fff, 0x1000, 0x2000));
}

test "report buffer is the exact worst case" {
    try std.testing.expect(reportSizeMax(.exec) <= report_buffer_size);
    try std.testing.expect(reportSizeMax(.pie_known) <= report_buffer_size);
    try std.testing.expect(reportSizeMax(.pie_external) <= report_buffer_size);
    try std.testing.expect(reportSizeMax(.pie_unknown) <= report_buffer_size);
}
