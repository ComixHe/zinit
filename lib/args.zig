// SPDX-FileCopyrightText: 2026 YuMing He <ComixHe1895@outlook.com>
//
// SPDX-License-Identifier: MIT

//! Command line: what the options mean, and the messages that explain them.

const std = @import("std");
const fuzz_input = @import("fuzz_input.zig");
const checks = @import("checks.zig");

const errors = @import("errors.zig");
const str = @import("str.zig");
const signal = @import("signal.zig");
const rewrite = @import("rewrite.zig");
const wait = @import("wait.zig");
const io = @import("io.zig");
const log = @import("log.zig");
const config = @import("config");

const ConfigError = errors.ConfigError;
const Sig = signal.Sig;
const writeAll = io.writeAll;
const ExitCodeSet = wait.ExitCodeSet;

const default_shutdown_timeout_s: u64 = 5;

fn shutdownTimeoutFrom(envs: [:null]const ?[*:0]const u8, explicit: ?u64) ?u64 {
    if (explicit) |seconds| return seconds;

    const text = str.getEnv(envs, "ZINIT_SHUTDOWN_TIMEOUT") orelse
        return default_shutdown_timeout_s;
    return str.parseDecimal(u64, text) catch null;
}

fn tracingChildFrom(envs: [:null]const ?[*:0]const u8) bool {
    const text = str.getEnv(envs, "ZINIT_TRACING_CHILD") orelse return config.tracing_child;
    if (std.ascii.eqlIgnoreCase(text, "OFF")) return false;
    if (std.ascii.eqlIgnoreCase(text, "ON")) return true;
    return config.tracing_child;
}

fn applySessionRewrites(session_rewrites: *?rewrite.Map) void {
    if (session_rewrites.* == null) session_rewrites.* = .init();
    const map = &session_rewrites.*.?;

    const to_stop = [_]u32{ @backingInt(Sig.TSTP), @backingInt(Sig.TTOU), @backingInt(Sig.TTIN) };
    for (to_stop) |from| {
        if (map.target(from) == null)
            map.set(from, @backingInt(Sig.STOP));
    }
}

fn parseLogLevel(text: []const u8) ?std.log.Level {
    if (std.ascii.eqlIgnoreCase(text, "error")) return .err;
    if (std.ascii.eqlIgnoreCase(text, "warn")) return .warn;
    if (std.ascii.eqlIgnoreCase(text, "info")) return .info;
    if (std.ascii.eqlIgnoreCase(text, "debug")) return .debug;
    return null;
}

fn logLevelText(level: std.log.Level) [:0]const u8 {
    return switch (level) {
        .err => "error",
        .warn => "warn",
        .info => "info",
        .debug => "debug",
    };
}

pub const Args = struct {
    log_level: std.log.Level,
    pdeath_signal: ?u32,
    rewrites: ?rewrite.Map,
    expected_exit: ExitCodeSet,
    subreaper: bool,
    new_session: bool,
    forward_group: bool,
    tracing_child: bool,
    shutdown_timeout_ns: u64,
    argv: [*:null]const ?[*:0]const u8,
    envs: [:null]const ?[*:0]const u8,

    pub const Action = union(enum) {
        run: Args,
        help,
        version,
    };

    /// What the option scan collected. Cross-option checks and environment
    /// merging happen in `resolve`, so `scan` stays a pure argv pass.
    const Scanned = struct {
        rewrite_map: ?rewrite.Map = null,
        log_level: ?std.log.Level = null,
        pdeath_signal: ?u32 = null,
        expected_exit: ExitCodeSet = .empty,
        shutdown_timeout_s: ?u64 = null,
        child_start: ?usize = null,
        subreaper: bool = false,
        new_session: bool = false,
        forward_group: bool = false,
        help: bool = false,
        version: bool = false,
    };

    const help_text =
        \\zinit - A tiny init for linux containers.
        \\
        \\Usage: zinit [options] <ARG>...
        \\
        \\Options:
        \\  -h, --help  Display this help and exit
        \\  -V, --version  Output version information and exit
        \\  --log-level <LEVEL> (Env: ZINIT_LOG_LEVEL)  Set log level: error, warn, info, or debug (default {s})
        \\  -p, --signal <SIGNAL>  The triggered signal when parent process dies
        \\  -s, --subreaper (Env: ZINIT_SUBREAPER)  Enable child subreaper mode
        \\  -n, --new-session  Enable new session mode
        \\  -g, --forward-group  Forward signals to the whole process group
        \\  -t, --shutdown-timeout <SECS> (Env: ZINIT_SHUTDOWN_TIMEOUT)  Descendant cleanup grace after exit (default 5)
        \\  -r, --rewrite <OLD:NEW>...  Rewrite a forwarded signal before sending to the child
        \\  (repeatable; use "0" as NEW to drop the signal)
        \\  -e, --expect-exit <CODE>...  Map child exit codes to 0 (repeatable)
        \\
        \\Environment variables:
        \\  ZINIT_TRACING_CHILD: If set, zinit will wait for SIGUSR1 to continue executing child process
        \\
        \\Homepage: https://github.com/ComixHe/zinit
        \\
    ;

    pub fn printHelp(fd: std.os.linux.fd_t) void {
        const text = comptime blk: {
            @setEvalBranchQuota(20_000);
            break :blk std.fmt.comptimePrint(help_text, .{logLevelText(log.default_level)});
        };

        output(fd, text);
    }

    pub fn printVersion(fd: std.os.linux.fd_t) void {
        output(fd, config.version ++ "\n");
    }

    fn output(fd: std.os.linux.fd_t, text: []const u8) void {
        var offset: usize = 0;
        while (offset < text.len) {
            switch (writeAll(fd, text[offset..])) {
                .complete => return,
                .incomplete => |result| {
                    offset += result.written;
                    if (result.errno != .INTR) return;
                },
            }
        }
    }

    fn reject(err: ConfigError, problem: []const u8, token: []const u8) ConfigError {
        log.err("{s}: {s}", .{ problem, token });
        return err;
    }

    inline fn rejectDuplicate(is_set: bool, arg: []const u8) ConfigError!void {
        if (is_set) return reject(ConfigError.InvalidParams, "duplicate option", arg);
    }

    const Option = enum {
        help,
        version,
        log_level,
        signal,
        subreaper,
        new_session,
        forward_group,
        shutdown_timeout,
        rewrite,
        expect_exit,
    };

    const OptionSpec = struct { long: []const u8, short: u8, kind: Option };
    const option_specs = [_]OptionSpec{
        .{ .long = "--help", .short = 'h', .kind = .help },
        .{ .long = "--version", .short = 'V', .kind = .version },
        .{ .long = "--log-level", .short = 0, .kind = .log_level },
        .{ .long = "--signal", .short = 'p', .kind = .signal },
        .{ .long = "--subreaper", .short = 's', .kind = .subreaper },
        .{ .long = "--new-session", .short = 'n', .kind = .new_session },
        .{ .long = "--forward-group", .short = 'g', .kind = .forward_group },
        .{ .long = "--shutdown-timeout", .short = 't', .kind = .shutdown_timeout },
        .{ .long = "--rewrite", .short = 'r', .kind = .rewrite },
        .{ .long = "--expect-exit", .short = 'e', .kind = .expect_exit },
    };

    const option_names = blk: {
        var names: []const u8 = "";
        var offsets: [option_specs.len + 1]u8 = undefined;
        var shorts: [option_specs.len]u8 = undefined;
        offsets[0] = 0;

        for (option_specs, 0..) |spec, i| {
            checks.comptimeCheck(@backingInt(spec.kind) == i, "args: option names must follow enum order");
            names = names ++ spec.long;
            offsets[i + 1] = @intCast(names.len);
            shorts[i] = spec.short;
        }

        const Names = struct {
            text: []const u8,
            offsets: [option_specs.len + 1]u8,
            shorts: [option_specs.len]u8,
        };

        break :blk Names{ .text = names, .offsets = offsets, .shorts = shorts };
    };

    fn lookup(arg: []const u8) ?Option {
        if (arg.len == 2 and arg[0] == '-') {
            for (option_names.shorts, 0..) |short, i| {
                if (arg[1] == short) return @fromBackingInt(@intCast(i));
            }

            return null;
        }

        for (0..option_specs.len) |i| {
            const name = option_names.text[option_names.offsets[i]..option_names.offsets[i + 1]];
            if (str.eql(arg, name)) return @fromBackingInt(@intCast(i));
        }

        return null;
    }

    /// Inlined: `err` is a constant at every call site, so the missing-value path
    /// is specialized instead of going through one shared copy.
    inline fn takeValue(
        vector: []const [*:0]const u8,
        index: *usize,
        arg: []const u8,
        err: ConfigError,
    ) ConfigError![:0]const u8 {
        index.* += 1;
        if (index.* >= vector.len) return reject(err, "missing value for", arg);
        return std.mem.span(vector[index.*]);
    }

    fn resolveLogLevel(
        init: std.process.Init.Minimal,
        from_flag: ?std.log.Level,
    ) ConfigError!std.log.Level {
        const requested: ?std.log.Level = from_flag orelse blk: {
            const text = str.getEnv(init.environ.block.slice, "ZINIT_LOG_LEVEL") orelse break :blk null;
            break :blk parseLogLevel(text) orelse
                return reject(ConfigError.InvalidParams, "unknown ZINIT_LOG_LEVEL", text);
        };

        const level = requested orelse return log.default_level;
        if (@backingInt(level) > @backingInt(config.max_log_level)) {
            const ceiling = comptime logLevelText(
                @fromBackingInt(@intCast(@backingInt(config.max_log_level))),
            );

            const asked = logLevelText(level);
            log.err("this build prints up to {s}; rebuild with -Dlog-level={s} for {s}", .{
                ceiling, asked, asked,
            });

            return ConfigError.InvalidParams;
        }

        return level;
    }

    /// Walks argv once and records the options. Each value is validated where
    /// it is parsed; the combination is checked by `resolve`.
    fn scan(vector: []const [*:0]const u8) ConfigError!Scanned {
        var options: Scanned = .{};

        var i: usize = 1;
        while (i < vector.len) : (i += 1) {
            const arg = std.mem.span(vector[i]);

            if (str.eql(arg, "--")) {
                i += 1;
                if (i < vector.len) options.child_start = i;
                break;
            }

            const option = lookup(arg) orelse {
                if (arg.len > 0 and arg[0] == '-') {
                    @branchHint(.cold);
                    return reject(ConfigError.InvalidParams, "unknown option", arg);
                }

                options.child_start = i;
                break;
            };

            switch (option) {
                .help => options.help = true,
                .version => options.version = true,
                .new_session => options.new_session = true,
                .subreaper => options.subreaper = true,
                .forward_group => options.forward_group = true,
                .shutdown_timeout => try setTimeout(&options, vector, &i, arg),
                .log_level => try setLogLevel(&options, vector, &i, arg),
                .signal => try setSignal(&options, vector, &i, arg),
                .rewrite => try addRewrite(&options, vector, &i, arg),
                .expect_exit => try addExpectedExit(&options, vector, &i, arg),
            }
        }

        return options;
    }

    inline fn setTimeout(
        options: *Scanned,
        vector: []const [*:0]const u8,
        i: *usize,
        arg: []const u8,
    ) ConfigError!void {
        try rejectDuplicate(options.shutdown_timeout_s != null, arg);

        const v = try takeValue(vector, i, arg, ConfigError.InvalidParams);
        options.shutdown_timeout_s = str.parseDecimal(u64, v) catch
            return reject(ConfigError.InvalidParams, "invalid --shutdown-timeout value", v);
    }

    inline fn setLogLevel(
        options: *Scanned,
        vector: []const [*:0]const u8,
        i: *usize,
        arg: []const u8,
    ) ConfigError!void {
        try rejectDuplicate(options.log_level != null, arg);

        const v = try takeValue(vector, i, arg, ConfigError.InvalidParams);
        options.log_level = parseLogLevel(v) orelse
            return reject(ConfigError.InvalidParams, "unknown log level", v);
    }

    inline fn setSignal(
        options: *Scanned,
        vector: []const [*:0]const u8,
        i: *usize,
        arg: []const u8,
    ) ConfigError!void {
        try rejectDuplicate(options.pdeath_signal != null, arg);

        const v = try takeValue(vector, i, arg, ConfigError.InvalidParams);
        options.pdeath_signal = signal.parse(v) catch |e|
            return reject(e, "unknown signal", v);
    }

    inline fn addRewrite(
        options: *Scanned,
        vector: []const [*:0]const u8,
        i: *usize,
        arg: []const u8,
    ) ConfigError!void {
        if (options.rewrite_map == null) options.rewrite_map = rewrite.Map.init();
        const v = try takeValue(vector, i, arg, ConfigError.InvalidRewrite);
        options.rewrite_map.?.parse(v) catch |e|
            return reject(e, "invalid --rewrite value", v);
    }

    inline fn addExpectedExit(
        options: *Scanned,
        vector: []const [*:0]const u8,
        i: *usize,
        arg: []const u8,
    ) ConfigError!void {
        const v = try takeValue(vector, i, arg, ConfigError.InvalidExitCode);
        const code = str.parseDecimal(u8, v) catch
            return reject(ConfigError.InvalidExitCode, "invalid --expect-exit code", v);

        options.expected_exit.set(code);
    }

    /// Merges the environment, validates the combination and builds the action.
    fn resolve(init: std.process.Init.Minimal, options: Scanned) ConfigError!Action {
        if (options.help and options.version) {
            @branchHint(.cold);
            log.err("cannot combine: -h/--help and -V/--version", .{});
            return ConfigError.InvalidParams;
        }

        if (options.help) return .help;

        if (options.version) return .version;

        const start = options.child_start orelse {
            @branchHint(.cold);
            log.err("no command to run", .{});
            return ConfigError.MissingCommand;
        };

        checks.check(start < init.args.vector.len, "args: child command start outside the argument vector");
        const log_level = try resolveLogLevel(init, options.log_level);

        const shutdown_timeout_s_final = shutdownTimeoutFrom(
            init.environ.block.slice,
            options.shutdown_timeout_s,
        ) orelse {
            @branchHint(.cold);
            log.err("invalid ZINIT_SHUTDOWN_TIMEOUT value: expected seconds", .{});
            return ConfigError.InvalidParams;
        };

        if (shutdown_timeout_s_final > std.math.maxInt(u64) / std.time.ns_per_s) {
            @branchHint(.cold);
            log.err("shutdown timeout is too large", .{});
            return ConfigError.InvalidParams;
        }

        const subreaper = options.subreaper or str.getEnv(init.environ.block.slice, "ZINIT_SUBREAPER") != null;
        const tracing_child = tracingChildFrom(init.environ.block.slice);

        var rewrite_map = options.rewrite_map;
        if (options.new_session) applySessionRewrites(&rewrite_map);

        const argv_base: [*:null]const ?[*:0]const u8 = @ptrCast(init.args.vector.ptr);

        return .{ .run = .{
            .log_level = log_level,
            .pdeath_signal = options.pdeath_signal,
            .rewrites = rewrite_map,
            .expected_exit = options.expected_exit,
            .subreaper = subreaper,
            .new_session = options.new_session,
            .forward_group = options.forward_group,
            .tracing_child = tracing_child,
            .shutdown_timeout_ns = shutdown_timeout_s_final * std.time.ns_per_s,
            .argv = argv_base + start,
            .envs = init.environ.block.slice,
        } };
    }

    pub fn parse(init: std.process.Init.Minimal) ConfigError!Action {
        return resolve(init, try scan(init.args.vector));
    }
};

test "Args.parse preserves legal option aliases, overrides and workload arguments" {
    const Context = struct {
        fn testOne(_: @This(), smith: *std.testing.Smith) anyerror!void {
            const seconds = smith.valueRangeAtMost(u64, 0, std.math.maxInt(u64) / std.time.ns_per_s);
            const exit_a = smith.value(u8);
            var exit_b = smith.value(u8);
            if (exit_b == exit_a) exit_b = exit_a +% 1;

            const subreaper = smith.value(bool);
            const session = smith.value(bool);
            const group = smith.value(bool);
            const tracing = smith.value(bool);
            const with_rewrite = smith.value(bool);
            const use_flags = smith.value(bool);

            const signal_choices = [_]struct { text: [:0]const u8, value: u32 }{
                .{ .text = "TERM", .value = @backingInt(Sig.TERM) },
                .{ .text = "INT", .value = @backingInt(Sig.INT) },
                .{ .text = "HUP", .value = @backingInt(Sig.HUP) },
                .{ .text = "USR1", .value = @backingInt(Sig.USR1) },
            };
            const signal_index = smith.valueRangeAtMost(u8, 0, signal_choices.len - 1);
            const signal_choice = signal_choices[signal_index];

            const allows_warn = comptime @as(u8, @backingInt(config.max_log_level)) >= @as(u8, @backingInt(std.log.Level.warn));
            const log_index = smith.valueRangeAtMost(u8, 0, if (allows_warn) 1 else 0);
            const log_text: [:0]const u8 = if (log_index == 1) "warn" else "error";
            const log_level: std.log.Level = if (log_index == 1) .warn else .err;

            var timeout_buf: [32]u8 = undefined;
            const timeout = try std.mem.printSentinel(&timeout_buf, "{d}", .{seconds}, 0);
            var exit_a_buf: [4]u8 = undefined;
            const exit_a_text = try std.mem.printSentinel(&exit_a_buf, "{d}", .{exit_a}, 0);
            var exit_b_buf: [4]u8 = undefined;
            const exit_b_text = try std.mem.printSentinel(&exit_b_buf, "{d}", .{exit_b}, 0);

            var payload_buf: [33]u8 = undefined;
            const n = smith.slice(payload_buf[0..32]);
            std.mem.replaceScalar(u8, payload_buf[0..n], 0, 'x');
            payload_buf[n] = 0;
            const payload = payload_buf[0..n :0];
            const workload = [_][:0]const u8{ "/workload", "", "two words", "--log-level", "--", payload };

            var env_buf: [4096]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&env_buf);
            var env: std.process.Environ.Map = .init(fba.allocator());
            try env.put("ZINIT_SHUTDOWN_TIMEOUT", if (use_flags) "invalid-seconds" else timeout);
            try env.put("ZINIT_LOG_LEVEL", if (use_flags) "invalid-level" else log_text);
            try env.put("ZINIT_TRACING_CHILD", if (tracing) "ON" else "OFF");
            const environ: std.process.Environ = .{ .block = try env.createPosixBlock(fba.allocator(), .{}) };

            const forms = [_]struct {
                timeout: [:0]const u8,
                signal: [:0]const u8,
                exit: [:0]const u8,
                subreaper: [:0]const u8,
                session: [:0]const u8,
                group: [:0]const u8,
            }{
                .{ .timeout = "-t", .signal = "-p", .exit = "-e", .subreaper = "-s", .session = "-n", .group = "-g" },
                .{ .timeout = "--shutdown-timeout", .signal = "--signal", .exit = "--expect-exit", .subreaper = "--subreaper", .session = "--new-session", .group = "--forward-group" },
            };

            for (forms) |form| {
                var storage: [32]?[*:0]const u8 = undefined;
                var argv: std.ArrayList(?[*:0]const u8) = .initBuffer(&storage);
                try argv.appendSliceBounded(&.{
                    "zinit",         form.signal.ptr, signal_choice.text.ptr,
                    form.exit.ptr,   exit_a_text.ptr, form.exit.ptr,
                    exit_b_text.ptr,
                });

                if (use_flags) try argv.appendSliceBounded(&.{
                    form.timeout.ptr, timeout.ptr, "--log-level", log_text.ptr,
                });

                if (subreaper) try argv.appendBounded(form.subreaper.ptr);
                if (session) try argv.appendBounded(form.session.ptr);
                if (group) try argv.appendBounded(form.group.ptr);
                if (with_rewrite) try argv.appendSliceBounded(&.{ "-r", "TERM:INT" });
                try argv.appendBounded("--");

                for (workload) |arg| try argv.appendBounded(arg.ptr);
                try argv.appendBounded(null);

                const action = try Args.parse(.{
                    .args = .{ .vector = @as([*]const [*:0]const u8, @ptrCast(argv.items.ptr))[0 .. argv.items.len - 1] },
                    .environ = environ,
                });

                const parsed = switch (action) {
                    .run => |parsed| parsed,
                    else => return error.TestUnexpectedResult,
                };

                try std.testing.expectEqual(seconds * std.time.ns_per_s, parsed.shutdown_timeout_ns);
                try std.testing.expectEqual(log_level, parsed.log_level);
                try std.testing.expectEqual(@as(?u32, signal_choice.value), parsed.pdeath_signal);
                try std.testing.expectEqual(subreaper, parsed.subreaper);
                try std.testing.expectEqual(session, parsed.new_session);
                try std.testing.expectEqual(group, parsed.forward_group);
                try std.testing.expectEqual(tracing, parsed.tracing_child);
                try std.testing.expectEqual(@as(usize, 2), parsed.expected_exit.count());
                try std.testing.expect(parsed.expected_exit.isSet(exit_a));
                try std.testing.expect(parsed.expected_exit.isSet(exit_b));

                if (with_rewrite or session) {
                    const map = parsed.rewrites.?;
                    if (with_rewrite) try std.testing.expectEqual(
                        @as(?u32, @backingInt(Sig.INT)),
                        map.target(@backingInt(Sig.TERM)),
                    );

                    if (session) {
                        try std.testing.expectEqual(
                            @as(?u32, @backingInt(Sig.STOP)),
                            map.target(@backingInt(Sig.TSTP)),
                        );
                        try std.testing.expectEqual(
                            @as(?u32, @backingInt(Sig.STOP)),
                            map.target(@backingInt(Sig.TTOU)),
                        );
                        try std.testing.expectEqual(
                            @as(?u32, @backingInt(Sig.STOP)),
                            map.target(@backingInt(Sig.TTIN)),
                        );
                    }
                } else {
                    try std.testing.expect(parsed.rewrites == null);
                }

                const actual = std.mem.span(parsed.argv);
                try std.testing.expectEqual(workload.len, actual.len);
                for (workload, actual) |expected, arg|
                    try std.testing.expectEqualStrings(expected, std.mem.span(arg.?));

                var env_index: usize = 0;
                while (environ.block.slice[env_index]) |expected| : (env_index += 1) {
                    const actual_env = parsed.envs[env_index] orelse return error.TestUnexpectedResult;
                    try std.testing.expectEqualStrings(std.mem.span(expected), std.mem.span(actual_env));
                }

                try std.testing.expect(parsed.envs[env_index] == null);
            }
        }
    };

    return std.testing.fuzz(Context{}, Context.testOne, .{
        .corpus = &.{ &@as([128]u8, @splat(0)), &@as([128]u8, @splat(0xff)), "legal argv and environment" },
    });
}

const EnvPair = struct {
    key: []const u8,
    value: []const u8,
};

const TestInput = struct {
    argv_storage: [32]?[*:0]const u8 = undefined,
    env_buf: [4096]u8 = undefined,

    fn parse(
        self: *TestInput,
        argv: []const [:0]const u8,
        env_pairs: []const EnvPair,
    ) !Args.Action {
        var fba = std.heap.FixedBufferAllocator.init(&self.env_buf);
        var env_map: std.process.Environ.Map = .init(fba.allocator());
        for (env_pairs) |pair| try env_map.put(pair.key, pair.value);

        for (argv, 0..) |arg, i| self.argv_storage[i] = arg.ptr;
        self.argv_storage[argv.len] = null;

        return Args.parse(.{
            .args = .{
                .vector = @as(
                    [*]const [*:0]const u8,
                    @ptrCast(self.argv_storage[0..argv.len :null].ptr),
                )[0..argv.len],
            },
            .environ = .{
                .block = try env_map.createPosixBlock(fba.allocator(), .{}),
            },
        });
    }
};

fn expectTag(action: Args.Action, comptime tag: std.meta.Tag(Args.Action)) !void {
    if (std.meta.activeTag(action) != tag) return error.TestUnexpectedResult;
}

fn expectRun(action: Args.Action) !Args {
    return switch (action) {
        .run => |parsed| parsed,
        else => error.TestUnexpectedResult,
    };
}

test "Args.parse contract: actions and defaults" {
    var input: TestInput = .{};

    try std.testing.expectError(ConfigError.MissingCommand, input.parse(&.{"zinit"}, &.{}));
    try expectTag(try input.parse(&.{ "zinit", "-h" }, &.{}), .help);
    try expectTag(try input.parse(&.{ "zinit", "--help" }, &.{}), .help);
    try expectTag(try input.parse(&.{ "zinit", "-V" }, &.{}), .version);
    try expectTag(try input.parse(&.{ "zinit", "--version" }, &.{}), .version);

    try std.testing.expectError(ConfigError.InvalidParams, input.parse(&.{ "zinit", "-h", "-V" }, &.{}));
    try std.testing.expectError(ConfigError.MissingCommand, input.parse(&.{ "zinit", "--" }, &.{}));
    try std.testing.expectError(ConfigError.MissingCommand, input.parse(&.{ "zinit", "-t", "1" }, &.{}));

    const parsed = try expectRun(try input.parse(&.{ "zinit", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(u64, 5 * std.time.ns_per_s), parsed.shutdown_timeout_ns);
    try std.testing.expectEqual(
        @as(u8, @backingInt(config.default_log_level)),
        @as(u8, @backingInt(parsed.log_level)),
    );

    try std.testing.expect(parsed.pdeath_signal == null);
    try std.testing.expect(!parsed.subreaper);
    try std.testing.expect(!parsed.new_session);
    try std.testing.expect(!parsed.forward_group);
    try std.testing.expectEqual(config.tracing_child, parsed.tracing_child);
    try std.testing.expect(parsed.rewrites == null);
    try std.testing.expectEqual(@as(usize, 0), parsed.expected_exit.count());
    try std.testing.expectEqualStrings("/bin/true", std.mem.span(parsed.argv[0].?));
    try std.testing.expect(parsed.argv[1] == null);
}

test "Args.parse contract: rejects malformed options" {
    var input: TestInput = .{};
    const cases = [_]struct {
        argv: []const [:0]const u8,
        err: ConfigError,
    }{
        .{ .argv = &.{ "zinit", "--unknown" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-x" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "--log-level=debug", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-t" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-p" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "--log-level" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-r" }, .err = ConfigError.InvalidRewrite },
        .{ .argv = &.{ "zinit", "-e" }, .err = ConfigError.InvalidExitCode },
        .{ .argv = &.{ "zinit", "-t", "1", "-t", "2", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-p", "TERM", "-p", "INT", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "--log-level", "warn", "--log-level", "info", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-t", "soon", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-t", "-1", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-t", "18446744073709551616", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-t", "18446744074", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-p", "0", "/bin/true" }, .err = ConfigError.InvalidSignal },
        .{ .argv = &.{ "zinit", "-p", "SIGRTMIN", "/bin/true" }, .err = ConfigError.InvalidSignal },
        .{ .argv = &.{ "zinit", "-p", "64", "/bin/true" }, .err = ConfigError.InvalidSignal },
        .{ .argv = &.{ "zinit", "--log-level", "loud", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-e", "256", "/bin/true" }, .err = ConfigError.InvalidExitCode },
        .{ .argv = &.{ "zinit", "-e", "-1", "/bin/true" }, .err = ConfigError.InvalidExitCode },
        .{ .argv = &.{ "zinit", "-r", "TERM", "/bin/true" }, .err = ConfigError.InvalidRewrite },
        .{ .argv = &.{ "zinit", "-r", "TERM:", "/bin/true" }, .err = ConfigError.InvalidParams },
        .{ .argv = &.{ "zinit", "-r", "TERM:INT", "-r", "INT:TERM", "/bin/true" }, .err = ConfigError.CycleRewrite },
    };

    for (cases) |case| try std.testing.expectError(case.err, input.parse(case.argv, &.{}));
}

test "Args.parse contract: environment values and precedence" {
    var input: TestInput = .{};

    const from_env = try expectRun(try input.parse(&.{ "zinit", "/bin/true" }, &.{
        .{ .key = "ZINIT_LOG_LEVEL", .value = "warn" },
        .{ .key = "ZINIT_SHUTDOWN_TIMEOUT", .value = "7" },
        .{ .key = "ZINIT_SUBREAPER", .value = "1" },
        .{ .key = "ZINIT_TRACING_CHILD", .value = "maybe" },
    }));

    try std.testing.expectEqual(std.log.Level.warn, from_env.log_level);
    try std.testing.expectEqual(@as(u64, 7 * std.time.ns_per_s), from_env.shutdown_timeout_ns);
    try std.testing.expect(from_env.subreaper);
    try std.testing.expectEqual(config.tracing_child, from_env.tracing_child);

    try std.testing.expectError(ConfigError.InvalidParams, input.parse(&.{ "zinit", "/bin/true" }, &.{
        .{ .key = "ZINIT_LOG_LEVEL", .value = "loud" },
    }));

    try std.testing.expectError(ConfigError.InvalidParams, input.parse(&.{ "zinit", "/bin/true" }, &.{
        .{ .key = "ZINIT_SHUTDOWN_TIMEOUT", .value = "soon" },
    }));

    try std.testing.expectError(ConfigError.InvalidParams, input.parse(&.{ "zinit", "/bin/true" }, &.{
        .{ .key = "ZINIT_SHUTDOWN_TIMEOUT", .value = "18446744074" },
    }));

    const overridden = try expectRun(try input.parse(&.{ "zinit", "-t", "1", "--log-level", "error", "/bin/true" }, &.{
        .{ .key = "ZINIT_LOG_LEVEL", .value = "loud" },
        .{ .key = "ZINIT_SHUTDOWN_TIMEOUT", .value = "soon" },
    }));

    try std.testing.expectEqual(std.log.Level.err, overridden.log_level);
    try std.testing.expectEqual(@as(u64, std.time.ns_per_s), overridden.shutdown_timeout_ns);
}

test "Args.parse contract: rewrites and new-session defaults" {
    var input: TestInput = .{};

    const term = @backingInt(Sig.TERM);
    const int = @backingInt(Sig.INT);
    const hup = @backingInt(Sig.HUP);
    const usr1 = @backingInt(Sig.USR1);
    const tstp = @backingInt(Sig.TSTP);
    const ttou = @backingInt(Sig.TTOU);
    const ttin = @backingInt(Sig.TTIN);
    const stop = @backingInt(Sig.STOP);

    const single = try expectRun(try input.parse(&.{ "zinit", "-r", "TERM:INT", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(?u32, int), single.rewrites.?.target(term));

    const drop = try expectRun(try input.parse(&.{ "zinit", "-r", "TERM:0", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(?u32, 0), drop.rewrites.?.target(term));

    const many = try expectRun(try input.parse(&.{ "zinit", "-r", "TERM:INT", "-r", "HUP:USR1", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(?u32, int), many.rewrites.?.target(term));
    try std.testing.expectEqual(@as(?u32, usr1), many.rewrites.?.target(hup));

    const session = try expectRun(try input.parse(&.{ "zinit", "-n", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(?u32, stop), session.rewrites.?.target(tstp));
    try std.testing.expectEqual(@as(?u32, stop), session.rewrites.?.target(ttou));
    try std.testing.expectEqual(@as(?u32, stop), session.rewrites.?.target(ttin));

    const custom = try expectRun(try input.parse(&.{ "zinit", "-n", "-r", "TSTP:TERM", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(?u32, term), custom.rewrites.?.target(tstp));
    try std.testing.expectEqual(@as(?u32, stop), custom.rewrites.?.target(ttou));
    try std.testing.expectEqual(@as(?u32, stop), custom.rewrites.?.target(ttin));
}

test "Args.parse contract: boundaries and workload argv" {
    var input: TestInput = .{};

    const max_seconds = std.math.maxInt(u64) / std.time.ns_per_s;
    const timeout = try expectRun(try input.parse(&.{ "zinit", "-t", "18446744073", "/bin/true" }, &.{}));
    try std.testing.expectEqual(max_seconds * std.time.ns_per_s, timeout.shutdown_timeout_ns);

    const exits = try expectRun(try input.parse(&.{ "zinit", "-e", "0", "-e", "255", "/bin/true" }, &.{}));
    try std.testing.expectEqual(@as(usize, 2), exits.expected_exit.count());
    try std.testing.expect(exits.expected_exit.isSet(0));
    try std.testing.expect(exits.expected_exit.isSet(255));
    try std.testing.expect(!exits.expected_exit.isSet(1));

    const short_signal = try expectRun(try input.parse(&.{ "zinit", "-p", "TERM", "/bin/true" }, &.{}));
    const long_signal = try expectRun(try input.parse(&.{ "zinit", "-p", "SIGTERM", "/bin/true" }, &.{}));
    try std.testing.expectEqual(short_signal.pdeath_signal, long_signal.pdeath_signal);

    const workload = try expectRun(try input.parse(&.{ "zinit", "--", "", "two words", "--version" }, &.{}));
    try std.testing.expectEqualStrings("", std.mem.span(workload.argv[0].?));
    try std.testing.expectEqualStrings("two words", std.mem.span(workload.argv[1].?));
    try std.testing.expectEqualStrings("--version", std.mem.span(workload.argv[2].?));
    try std.testing.expect(workload.argv[3] == null);

    const first_non_option = try expectRun(try input.parse(&.{ "zinit", "-t", "1", "/bin/true" }, &.{}));
    try std.testing.expectEqualStrings("/bin/true", std.mem.span(first_non_option.argv[0].?));
    try std.testing.expect(first_non_option.argv[1] == null);
}

test "Args.parse contract: build log-level ceiling" {
    if (comptime @as(u8, @backingInt(config.max_log_level)) >= @as(u8, @backingInt(std.log.Level.debug))) return;

    var input: TestInput = .{};
    try std.testing.expectError(ConfigError.InvalidParams, input.parse(&.{ "zinit", "--log-level", "debug", "/bin/true" }, &.{}));
}

test "Args.parse never panics on arbitrary argv and environment" {
    const Context = struct {
        fn testOne(_: @This(), smith: *std.testing.Smith) anyerror!void {
            var raw: [512]u8 = undefined;
            const n: usize = smith.slice(&raw);

            var text: [raw.len + 1]u8 = undefined;
            @memcpy(text[0..n], raw[0..n]);
            text[n] = 0;

            var vector: [65]?[*:0]const u8 = undefined;
            vector[0] = "zinit";
            var count: usize = 1;

            var env_bytes: [4096]u8 = undefined;
            var env_fba = std.heap.FixedBufferAllocator.init(&env_bytes);
            var env_map: std.process.Environ.Map = .init(env_fba.allocator());

            var tokens = std.mem.splitScalar(u8, text[0..n], 0);
            while (tokens.next()) |token| {
                if (count + 1 < vector.len) {
                    vector[count] = @ptrCast(token.ptr);
                    count += 1;
                }

                if (std.mem.findScalar(u8, token, '=')) |eq| {
                    if (eq > 0 and env_map.count() < 8) {
                        env_map.put(token[0..eq], token[eq + 1 ..]) catch {};
                    }
                }
            }

            const environ: std.process.Environ = .{
                .block = env_map.createPosixBlock(env_fba.allocator(), .{}) catch
                    std.process.Environ.empty.block,
            };

            vector[count] = null;

            const action = Args.parse(.{
                .args = .{ .vector = @as([*]const [*:0]const u8, @ptrCast(vector[0..count :null].ptr))[0..count] },
                .environ = environ,
            }) catch return;

            switch (action) {
                .run => |parsed| {
                    try std.testing.expect(parsed.argv[0] != null);
                    try std.testing.expectEqual(
                        @as(u64, 0),
                        parsed.shutdown_timeout_ns % std.time.ns_per_s,
                    );

                    if (parsed.pdeath_signal) |sig| {
                        try std.testing.expect(signal.isStandard(sig));
                    }

                    if (parsed.rewrites) |map| {
                        var sig: u32 = 1;
                        while (sig < std.os.linux.NSIG) : (sig += 1) {
                            const target = map.target(sig);
                            if (target) |rewritten| {
                                try std.testing.expect(
                                    rewritten == 0 or signal.isStandard(rewritten),
                                );
                            }
                        }
                    }
                },
                .help, .version => {},
            }
        }
    };

    return std.testing.fuzz(Context{}, Context.testOne, .{
        .corpus = &.{
            fuzz_input.slice(&@as([80]u8, @splat(0))),
            fuzz_input.slice("-t\x0031"),
            fuzz_input.slice("--log-level\x00debug"),
            fuzz_input.slice("-p\x00TERM"),
            fuzz_input.slice("-r\x00TERM:INT"),
            fuzz_input.slice("-e\x00143\x00-e\x00130"),
            fuzz_input.slice("-s\x00-n\x00-g"),
            fuzz_input.slice("--\x00/bin/true"),
            fuzz_input.slice("-t\x005\x00--\x00/bin/true"),
            fuzz_input.slice("-s\x00--\x00/bin/true"),
            fuzz_input.slice("-r\x00TERM:INT\x00--\x00/bin/true"),
            fuzz_input.slice("--log-level\x00info\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_SUBREAPER=1"),
            fuzz_input.slice("ZINIT_TRACING_CHILD=ON"),
            fuzz_input.slice("ZINIT_LOG_LEVEL=debug"),
            fuzz_input.slice("ZINIT_SHUTDOWN_TIMEOUT=18446744073"),
            fuzz_input.slice("-n\x00--\x00/bin/true"),
            fuzz_input.slice("-n\x00-r\x00TSTP:INT\x00--\x00/bin/true"),
            fuzz_input.slice("-n\x00-r\x00TTIN:0\x00--\x00/bin/true"),
            fuzz_input.slice("-n\x00-r\x00TSTP:0\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x00SIGTERM\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x00sigterm\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x0034\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x0099999999999999999999\x00--\x00/bin/true"),
            fuzz_input.slice("--log-level\x00junk"),
            fuzz_input.slice("ZINIT_LOG_LEVEL=junk"),
            fuzz_input.slice("ZINIT_TRACING_CHILD=MAYBE"),
            fuzz_input.slice("ZINIT_SHUTDOWN_TIMEOUT=junk"),
            fuzz_input.slice("ZINIT_SHUTDOWN_TIMEOUT=18446744073709551616"),
            fuzz_input.slice("-h"),
            fuzz_input.slice("-h\x00-V"),
            fuzz_input.slice(""),
            fuzz_input.slice("-t\x001\x00-t\x002"),
            fuzz_input.slice("--log-level\x00info\x00--log-level\x00info"),
            fuzz_input.slice("-t"),
            fuzz_input.slice("-t\x0018446744073709551616"),
            fuzz_input.slice("-r\x00TERM"),
            fuzz_input.slice("-r\x00TERM:"),
            fuzz_input.slice("-r\x00TERM:INTRA"),
            fuzz_input.slice("-e\x00300"),
            fuzz_input.slice("--log-level\x00junk\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_LOG_LEVEL=junk\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_TRACING_CHILD=MAYBE\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_TRACING_CHILD=OFF\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_TRACING_CHILD=ON\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_SHUTDOWN_TIMEOUT=junk\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_SHUTDOWN_TIMEOUT=18446744073709551616\x00--\x00/bin/true"),
            fuzz_input.slice("ZINIT_SUBREAPER=1\x00--\x00/bin/true"),
            fuzz_input.slice("--log-level\x00warn\x00--\x00/bin/true"),
            fuzz_input.slice("--log-level\x00error\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x000\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x0032\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x0065\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x00SIGRTMIN\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x00SIGSIGTERM\x00--\x00/bin/true"),
            fuzz_input.slice("-p\x00\x00--\x00/bin/true"),
        },
    });
}
