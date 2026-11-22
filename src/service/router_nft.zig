//! The router's rules: which traffic of the local network comes to the
//! service, which passes it by and which goes nowhere. One nftables table
//! of our own (`inet blackwall_router`), next to the system's firewall,
//! replaced whole in one transaction.
//!
//! The kernel sorts as much as it can, so that what goes direct never
//! enters the service (and keeps the router's flow offloading):
//!
//!   blocked devices                      dropped
//!   to the router, the local network     pass
//!   to a VPN server                      pass (a device's own VPN client)
//!   name lookups (port 53)               redirected to our resolver
//!   to a fake address (198.18.0.0/15)    to the service: a name it routes
//!   devices routed direct                pass
//!   everything else                      to the service
//!
//! "To the service" is TPROXY: the kernel hands the connection to our
//! listening socket with its real destination. When nothing listens (the
//! service is gone) the rule does not match and the next one drops the
//! packet: that is the kill switch. The table stays until it is removed.
//!
//! With `default_direct` (the network's default route is direct, or the
//! VPN is off and only held devices are caught) the last line turns into
//! "devices routed through the VPN: to the service; the rest pass".

const std = @import("std");

pub const table = "blackwall_router";
/// the mark TPROXY puts on what it takes; a routing rule sends marked
/// packets to the loopback (router.zig)
pub const mark: u32 = 0xb1;
pub const route_table: u32 = 177;

pub const Mac = [6]u8;

pub const Ipv6 = enum {
    /// carried like IPv4
    tunnel,
    /// refused for what would go to the service
    block,
    /// left to the network
    system,
};

pub const Options = struct {
    /// interfaces of the local network ("br-lan")
    lan: []const []const u8,
    tproxy_port: u16,
    dns_port: u16,
    servers4: []const [4]u8 = &.{},
    /// devices whose route is direct
    direct: []const Mac = &.{},
    /// devices with no network
    blocked: []const Mac = &.{},
    /// devices routed through the service by a rule of their own
    /// (matters with `default_direct`)
    held: []const Mac = &.{},
    default_direct: bool = false,
    ipv6: Ipv6 = .tunnel,
};

/// A script for `nft -f -`.
pub fn rules(gpa: std.mem.Allocator, o: Options) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = &out.writer;
    // declaring it first makes the delete succeed when it is not there yet
    try w.writeAll("table inet " ++ table ++ "\ndelete table inet " ++ table ++ "\ntable inet " ++ table ++ " {\n");

    try w.writeAll("    chain dns {\n        type nat hook prerouting priority dstnat - 5; policy accept;\n");
    try w.writeAll("        iifname != ");
    try names(w, o.lan);
    try w.writeAll(" return\n");
    if (o.blocked.len > 0) {
        try w.writeAll("        ether saddr ");
        try macs(w, o.blocked);
        try w.writeAll(" return\n");
    }
    // whatever resolver a device asks (many have 8.8.8.8 built in), ours answers
    try w.print("        udp dport 53 redirect to :{d}\n    }}\n", .{o.dns_port});

    try w.writeAll("    chain pre {\n        type filter hook prerouting priority mangle; policy accept;\n");
    try w.writeAll("        iifname != ");
    try names(w, o.lan);
    try w.writeAll(" return\n");
    if (o.blocked.len > 0) {
        try w.writeAll("        ether saddr ");
        try macs(w, o.blocked);
        try w.writeAll(" drop\n");
    }
    try w.writeAll("        fib daddr type { local, broadcast, multicast, anycast } return\n");
    try w.writeAll("        ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } return\n");
    try w.writeAll("        ip6 daddr { ::1, fe80::/10, fc00::/7, ff00::/8 } return\n");
    if (o.servers4.len > 0) {
        try w.writeAll("        ip daddr { ");
        for (o.servers4, 0..) |ip, i| {
            if (i > 0) try w.writeAll(", ");
            try w.print("{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] });
        }
        try w.writeAll(" } return\n");
    }
    // name lookups go to our resolver (chain dns); over TCP they are cut,
    // and so is DNS over TLS, so a device asks again in the plain way
    try w.writeAll("        udp dport 53 return\n");
    try w.writeAll("        tcp dport { 53, 853 } drop\n");
    try w.writeAll("        ip daddr 198.18.0.0/15 goto service\n");
    if (o.direct.len > 0) {
        try w.writeAll("        ether saddr ");
        try macs(w, o.direct);
        try w.writeAll(" return\n");
    }
    if (o.default_direct) {
        if (o.held.len > 0) {
            try w.writeAll("        ether saddr ");
            try macs(w, o.held);
            try w.writeAll(" goto service\n");
        }
    } else try w.writeAll("        goto service\n");
    try w.writeAll("    }\n");

    try w.writeAll("    chain service {\n");
    switch (o.ipv6) {
        .tunnel => {},
        .block => try w.writeAll("        meta nfproto ipv6 drop\n"),
        .system => try w.writeAll("        meta nfproto ipv6 return\n"),
    }
    try w.print("        meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:{d} meta mark set 0x{x} accept\n", .{ o.tproxy_port, mark });
    if (o.ipv6 == .tunnel)
        try w.print("        meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to [::1]:{d} meta mark set 0x{x} accept\n", .{ o.tproxy_port, mark });
    // nothing listens, or not TCP or UDP: held, never let out
    try w.writeAll("        drop\n    }\n}\n");
    return out.toOwnedSlice();
}

/// A script that removes the table (and is fine when there is none).
pub const remove_script = "table inet " ++ table ++ "\ndelete table inet " ++ table ++ "\n";

fn names(w: *std.Io.Writer, list: []const []const u8) !void {
    try w.writeAll("{ ");
    for (list, 0..) |n, i| {
        if (i > 0) try w.writeAll(", ");
        try w.print("\"{s}\"", .{n});
    }
    try w.writeAll(" }");
}

fn macs(w: *std.Io.Writer, list: []const Mac) !void {
    try w.writeAll("{ ");
    for (list, 0..) |m, i| {
        if (i > 0) try w.writeAll(", ");
        try w.print("{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{ m[0], m[1], m[2], m[3], m[4], m[5] });
    }
    try w.writeAll(" }");
}

/// "aa:bb:cc:dd:ee:ff" (either case, ':' or '-') → the address.
pub fn parseMac(text: []const u8) ?Mac {
    if (text.len != 17) return null;
    var m: Mac = undefined;
    for (&m, 0..) |*b, i| {
        if (i > 0 and text[i * 3 - 1] != ':' and text[i * 3 - 1] != '-') return null;
        b.* = std.fmt.parseInt(u8, text[i * 3 ..][0..2], 16) catch return null;
    }
    return m;
}

/// The address as devices are named in the configuration: lower case, ':'.
pub fn formatMac(m: Mac, buf: *[17]u8) []const u8 {
    return std.fmt.bufPrint(buf, "{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{ m[0], m[1], m[2], m[3], m[4], m[5] }) catch unreachable;
}

/// An interface name that is safe inside the script's quotes.
pub fn validName(n: []const u8) bool {
    if (n.len == 0 or n.len > 15) return false;
    for (n) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.' and ch != '@') return false;
    return true;
}

test "everything through the VPN: blocked, direct, servers, then the service or nothing" {
    const gpa = std.testing.allocator;
    const text = try rules(gpa, .{
        .lan = &.{"br-lan"},
        .tproxy_port = 7893,
        .dns_port = 5353,
        .servers4 = &.{.{ 203, 0, 113, 7 }},
        .direct = &.{.{ 0xaa, 0xbb, 0xcc, 0, 0, 1 }},
        .blocked = &.{.{ 0xaa, 0xbb, 0xcc, 0, 0, 2 }},
    });
    defer gpa.free(text);
    try std.testing.expectEqualStrings(
        \\table inet blackwall_router
        \\delete table inet blackwall_router
        \\table inet blackwall_router {
        \\    chain dns {
        \\        type nat hook prerouting priority dstnat - 5; policy accept;
        \\        iifname != { "br-lan" } return
        \\        ether saddr { aa:bb:cc:00:00:02 } return
        \\        udp dport 53 redirect to :5353
        \\    }
        \\    chain pre {
        \\        type filter hook prerouting priority mangle; policy accept;
        \\        iifname != { "br-lan" } return
        \\        ether saddr { aa:bb:cc:00:00:02 } drop
        \\        fib daddr type { local, broadcast, multicast, anycast } return
        \\        ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } return
        \\        ip6 daddr { ::1, fe80::/10, fc00::/7, ff00::/8 } return
        \\        ip daddr { 203.0.113.7 } return
        \\        udp dport 53 return
        \\        tcp dport { 53, 853 } drop
        \\        ip daddr 198.18.0.0/15 goto service
        \\        ether saddr { aa:bb:cc:00:00:01 } return
        \\        goto service
        \\    }
        \\    chain service {
        \\        meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:7893 meta mark set 0xb1 accept
        \\        meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:7893 meta mark set 0xb1 accept
        \\        drop
        \\    }
        \\}
        \\
    , text);
}

test "the network goes direct: only held devices and fake addresses reach the service" {
    const gpa = std.testing.allocator;
    const text = try rules(gpa, .{
        .lan = &.{ "br-lan", "br-guest" },
        .tproxy_port = 7893,
        .dns_port = 5353,
        .held = &.{.{ 1, 2, 3, 4, 5, 6 }},
        .default_direct = true,
        .ipv6 = .block,
    });
    defer gpa.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "iifname != { \"br-lan\", \"br-guest\" } return") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "ip daddr 198.18.0.0/15 goto service\n        ether saddr { 01:02:03:04:05:06 } goto service\n    }") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "chain service {\n        meta nfproto ipv6 drop\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "tproxy ip6") == null);
    // no empty sets: nft refuses them
    try std.testing.expect(std.mem.indexOf(u8, text, "{  }") == null);
}

test "device addresses as text" {
    var buf: [17]u8 = undefined;
    try std.testing.expectEqualStrings("0a:1b:2c:3d:4e:5f", formatMac(parseMac("0A-1b-2C:3d:4E:5f").?, &buf));
    try std.testing.expect(parseMac("0a:1b:2c:3d:4e") == null);
    try std.testing.expect(parseMac("0a:1b:2c:3d:4e:5g") == null);
    try std.testing.expect(validName("br-lan") and validName("eth0.2") and !validName("a\"b") and !validName(""));
}
