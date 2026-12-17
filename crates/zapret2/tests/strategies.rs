mod common;

use std::fs;
use std::path::Path;

use zapret2::Engine;
use zapret2::strategies::{self, args, check, claim, split, tail};

fn engine(root: &Path) -> Engine {
    common::fake_engine(root, "", common::LIB);
    Engine::open(root).unwrap()
}

fn names(data: &Path) -> Vec<(String, bool)> {
    strategies::list(data)
        .unwrap()
        .into_iter()
        .map(|s| (s.name, s.builtin))
        .collect()
}

/// The built-in ones: bol-van's two, then the Flowseal copies.
fn built_in() -> Vec<(String, bool)> {
    names(tempfile::tempdir().unwrap().path())
}

#[test]
fn built_in_ones_come_first_then_the_users_in_natural_order() {
    let data = tempfile::tempdir().unwrap();
    let own = strategies::dir(data.path());
    fs::create_dir_all(&own).unwrap();
    for file in ["b 10.txt", "b 9.txt", "a.txt", "General.txt", "notes.md"] {
        fs::write(own.join(file), "--wf-tcp-out=443").unwrap();
    }
    fs::write(own.join("bom.txt"), "\u{feff}--wf-tcp-out=80").unwrap();
    let expected: Vec<(String, bool)> = built_in()
        .into_iter()
        .chain(
            ["a", "b 9", "b 10", "bom"]
                .iter()
                .map(|name| (name.to_string(), false)),
        )
        .collect();
    assert_eq!(names(data.path()), expected);
    let bom = strategies::find(data.path(), "BOM").unwrap();
    assert_eq!(bom.text, "--wf-tcp-out=80");
    assert_eq!(bom.full_name(), "zapret2:bom");
    assert!(strategies::find(data.path(), "c").is_err());
}

#[test]
fn without_a_folder_there_are_the_built_in_ones() {
    let data = tempfile::tempdir().unwrap();
    let all = names(data.path());
    let names: Vec<(String, bool)> = all
        .iter()
        .filter(|(name, _)| !strategies::is_tun(name))
        .cloned()
        .collect();
    assert_eq!(
        names[..2],
        [
            ("general".to_owned(), true),
            ("general-sni".to_owned(), true)
        ]
    );
    assert!(names.contains(&("general (ALT11)".to_owned(), true)));
    assert!(names.contains(&("general (Flowseal)".to_owned(), true)));
    assert!(names.contains(&("general (ALT14)".to_owned(), true)));
    assert!(names.contains(&("general (FAKE TLS AUTO ALT4)".to_owned(), true)));
    // general, general-sni and the 24 Flowseal copies.
    assert_eq!(names.len(), 26, "{names:?}");
    // On Windows each one is followed by its TUN twin.
    let twins = if cfg!(windows) { 26 } else { 0 };
    assert_eq!(all.len(), 26 + twins, "{all:?}");
    if cfg!(windows) {
        assert_eq!(
            all[..2],
            [
                ("general".to_owned(), true),
                ("general-tun".to_owned(), true)
            ]
        );
    }
}

#[test]
fn flowseal_copies_are_listed_in_natural_order() {
    let data = tempfile::tempdir().unwrap();
    let copies: Vec<String> = strategies::list(data.path())
        .unwrap()
        .into_iter()
        .filter(|s| s.flowseal_copy && !s.tun)
        .map(|s| s.name)
        .collect();
    let mut sorted = copies.clone();
    sorted.sort_by_key(|name| zapret::natural_key(name));
    assert_eq!(copies, sorted);
}

#[test]
fn a_save_claims_a_new_name_or_one_of_the_users() {
    let data = tempfile::tempdir().unwrap();
    let err =
        |name: &str, create: bool| format!("{:#}", claim(data.path(), name, create).unwrap_err());
    assert!(err("General", true).contains("built in"));
    assert!(err("mine", false).contains("no zapret2 strategy of yours"));
    assert!(err("a/b", true).contains("1-40"));
    assert_eq!(claim(data.path(), " mine ", true).unwrap(), "mine");
    strategies::write(data.path(), "mine", "--wf-tcp-out=443\n").unwrap();
    assert!(err("MINE", true).contains("taken"));
    assert_eq!(claim(data.path(), "mine", false).unwrap(), "mine");
}

#[test]
fn only_the_users_strategies_that_are_not_active_are_deleted() {
    let data = tempfile::tempdir().unwrap();
    strategies::write(data.path(), "mine", "--wf-tcp-out=443\n").unwrap();
    let err = |name: &str, active: Option<&str>| {
        format!(
            "{:#}",
            strategies::delete(data.path(), name, active).unwrap_err()
        )
    };
    assert!(err("general", None).contains("built in"));
    assert!(err("mine", Some("ZAPRET2:Mine")).contains("active"));
    strategies::delete(data.path(), "Mine", Some("zapret2:general")).unwrap();
    assert!(!strategies::dir(data.path()).join("mine.txt").exists());
}

#[test]
fn comment_lines_go_and_zapret2_hashes_stay() {
    let text = "# a comment\r\n--wf-tcp-out=443\r\n\r\n  # indented comment\n--lua-desync=fake:blob=x:tls_mod=sni=%var:repeats=#var\n";
    assert_eq!(
        args(text),
        "--wf-tcp-out=443 --lua-desync=fake:blob=x:tls_mod=sni=%var:repeats=#var"
    );
}

#[test]
fn a_byte_order_mark_does_not_turn_the_first_comment_into_arguments() {
    // `trim` keeps U+FEFF, so a text with a BOM (the editor, the CLI) must lose it in `args`.
    assert_eq!(args("\u{feff}# comment\n--x"), "--x");
    assert_eq!(args("\u{feff}--x\n# comment"), "--x");
}

#[cfg(windows)]
#[test]
fn a_file_that_cannot_be_read_is_skipped_and_the_rest_still_works() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let data = tempfile::tempdir().unwrap();
    for name in ["mine", "locked"] {
        strategies::write(data.path(), name, "--wf-tcp-out=443\n").unwrap();
    }
    // Held with no sharing, as an editor or a scanner may: every other open fails (os error 32).
    let locked = strategies::dir(data.path()).join("locked.txt");
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();
    assert!(fs::read(&locked).is_err());
    // The built-in ones, then these of the user's.
    let listed = |users: &[&str]| -> Vec<(String, bool)> {
        built_in()
            .into_iter()
            .chain(users.iter().map(|name| (name.to_string(), false)))
            .collect()
    };
    assert_eq!(names(data.path()), listed(&["mine"]));
    strategies::delete(data.path(), "mine", None).unwrap();
    assert_eq!(names(data.path()), listed(&[]));
    // Skipped, not forgotten: it is listed again once it can be read.
    drop(held);
    assert_eq!(names(data.path()), listed(&["locked"]));
}

#[test]
fn the_command_line_fills_every_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    // Spaces as in `C:\Program Files\…`: every path must stay one quoted argument.
    let engine = engine(&dir.path().join("zapret 2"));
    let text = "--wf-tcp-out=443,%GameFilterTCP% --wf-udp-out=443,%GameFilterUDP%\n\
                --lua-init=@\"%LUA%zapret-lib.lua\" --blob=a:@\"%FILES%fake\\a.bin\"\n\
                --hostlist=\"%LISTS%list-general.txt\" --blob=b:@\"%bin%stun.bin\" --filter-tcp=%GameFilter%";
    let root = engine.root().display().to_string();
    let s = std::path::MAIN_SEPARATOR;
    let line = tail(&engine, text).unwrap();
    assert_eq!(
        line,
        format!(
            "--chdir=\"{root}\" --wf-tcp-out=443,1024-65535 --wf-udp-out=443,1024-65535 \
             --lua-init=@\"{root}{s}lua{s}zapret-lib.lua\" --blob=a:@\"{root}{s}files{s}fake\\a.bin\" \
             --hostlist=\"{root}{s}lists{s}list-general.txt\" --blob=b:@\"{root}{s}bin{s}stun.bin\" --filter-tcp=1024-65535"
        )
    );
    let tokens = zapret::quoted_tokens(&line);
    assert_eq!(tokens.len(), 8, "{tokens:?}");
    assert_eq!(tokens[0], format!("--chdir=\"{root}\""));
    assert_eq!(
        tokens[5],
        format!("--hostlist=\"{root}{s}lists{s}list-general.txt\"")
    );
    let off = tail(&engine.clone().with_game_filter(false), text).unwrap();
    assert!(
        off.contains("--wf-tcp-out=443,12 --wf-udp-out=443,12"),
        "{off}"
    );
    assert!(off.ends_with("--filter-tcp=12"), "{off}");
}

#[test]
fn the_lists_and_fakes_are_written_once_and_then_left_to_the_user() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let lists = strategies::lists_dir(&engine);
    tail(&engine, "--wf-tcp-out=443").unwrap();
    for file in ["list-general.txt", "list-general-user.txt", "ipset-all.txt"] {
        assert!(
            !fs::read(lists.join(file)).unwrap().is_empty(),
            "{file}: an empty list matches everything"
        );
    }
    assert!(strategies::bin_dir(&engine).join("stun.bin").is_file());
    assert!(engine.lua().join("quic-upgrade.lua").is_file());
    fs::write(
        lists.join("list-general.txt"),
        "mine.example
",
    )
    .unwrap();
    tail(&engine, "--wf-tcp-out=443").unwrap();
    assert_eq!(
        fs::read_to_string(lists.join("list-general.txt")).unwrap(),
        "mine.example
"
    );
}

#[test]
fn an_upgrade_takes_the_flowseal_folders_lists_and_fakes() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir.path().join("zapret2"));
    let flowseal = dir.path().join("Flowseal");
    fs::create_dir_all(flowseal.join("lists")).unwrap();
    fs::create_dir_all(flowseal.join("bin")).unwrap();
    fs::write(
        flowseal.join("lists").join("ipset-all.txt"),
        "1.1.1.0/24
",
    )
    .unwrap();
    fs::write(
        flowseal.join("lists").join("other.txt"),
        "x
",
    )
    .unwrap();
    fs::write(flowseal.join("bin").join("stun.bin"), "mine").unwrap();
    fs::create_dir_all(flowseal.join("lua")).unwrap();
    fs::write(flowseal.join("lua").join("quic-upgrade.lua"), "-- mine").unwrap();
    // A list the zapret2 folder already has stays as it is.
    let lists = strategies::lists_dir(&engine);
    fs::create_dir_all(&lists).unwrap();
    fs::write(
        lists.join("list-google.txt"),
        "own
",
    )
    .unwrap();
    fs::write(
        flowseal.join("lists").join("list-google.txt"),
        "theirs
",
    )
    .unwrap();

    let mut copied = strategies::adopt_files(&engine, &flowseal);
    copied.sort();
    assert_eq!(copied, ["ipset-all.txt", "quic-upgrade.lua", "stun.bin"]);
    assert_eq!(
        fs::read_to_string(lists.join("ipset-all.txt")).unwrap(),
        "1.1.1.0/24
"
    );
    assert_eq!(
        fs::read_to_string(lists.join("list-google.txt")).unwrap(),
        "own
"
    );
    assert!(
        !lists.join("other.txt").exists(),
        "only what the strategies use"
    );
    assert!(strategies::adopt_files(&engine, &flowseal).is_empty());
}

/// A lenient first pass, not winws2's own option parsing: step 3 (`--intercept=0`) is the real
/// check.
#[test]
fn the_static_check_looks_for_each_desync_function_in_the_lua_files_and_inits() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    fs::write(
        engine.lua().join("zapret-antidpi.lua"),
        "function fake(ctx, desync)\nend\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("mine.lua"),
        "function mine(ctx, desync) end",
    )
    .unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let theirs = elsewhere.path().join("theirs.lua");
    fs::write(&theirs, "function theirs(ctx, desync) end").unwrap();
    let ok = format!(
        "--chdir=\"{}\" --lua-init=@mine.lua --lua-init=@\"{}\" \
         --lua-init=\"function inline(ctx, desync) end\" --lua-desync=fake:blob=x \
         --new --lua-desync=mine --lua-desync=theirs:x=1 --lua-desync=inline",
        engine.root().display(),
        theirs.display()
    );
    check(&engine, &ok).unwrap();
    let err = format!(
        "{:#}",
        check(
            &engine,
            "--lua-desync=fakee:blob=x --lua-desync=multisplit:pos=1 --lua-desync=fakee"
        )
        .unwrap_err()
    );
    assert!(err.contains("fakee, multisplit"), "{err}");
    let err = format!(
        "{:#}",
        check(&engine, "--lua-init=@missing.lua --lua-desync=fake").unwrap_err()
    );
    assert!(err.contains("missing.lua"), "{err}");
}

#[test]
fn a_quote_before_the_at_sign_still_names_a_lua_init_file() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let spaced = dir.path().join("My Lua");
    fs::create_dir_all(&spaced).unwrap();
    let file = spaced.join("x.lua");
    fs::write(&file, "function spaced(ctx, desync) end").unwrap();
    // A file with a space, whichever side of the `@` the quote is on: not inline code.
    for init in [
        format!("--lua-init=\"@{}\"", file.display()),
        format!("--lua-init=@\"{}\"", file.display()),
    ] {
        check(&engine, &format!("{init} --lua-desync=spaced:x=1")).unwrap();
    }
    let err = format!(
        "{:#}",
        check(&engine, "--lua-init=\"@missing.lua\"").unwrap_err()
    );
    assert!(err.contains("missing.lua"), "{err}");
}

#[test]
fn a_quoted_desync_option_is_checked_like_an_unquoted_one() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let err = format!(
        "{:#}",
        check(
            &engine,
            "\"--lua-desync=fakee:blob=x\" --lua-desync=\"multisplit:pos=1\""
        )
        .unwrap_err()
    );
    assert!(err.contains("fakee, multisplit"), "{err}");
}

#[test]
fn a_backslash_before_a_quote_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let err = format!(
        "{:#}",
        check(
            &engine,
            r#"--hostlist="E:\Zapret\lists\" --lua-desync=fake"#
        )
        .unwrap_err()
    );
    assert!(err.contains(r#"\""#), "{err}");
}

#[test]
fn the_card_shows_the_global_part_and_each_profile() {
    let (global, profiles) = split(
        "--wf-tcp-out=443 --ipcache-hostname=1 --lua-init=@\"a b.lua\" --blob=x:0x00 \
         --filter-tcp=443 --lua-desync=fake \
         --new --filter-udp=443 --lua-desync=fake:blob=x --new=last --filter-l7=stun --new",
    );
    assert_eq!(
        global,
        "--wf-tcp-out=443 --ipcache-hostname=1 --lua-init=@\"a b.lua\" --blob=x:0x00"
    );
    assert_eq!(
        profiles,
        [
            "--filter-tcp=443 --lua-desync=fake",
            "--filter-udp=443 --lua-desync=fake:blob=x",
            "--filter-l7=stun"
        ]
    );
}

/// The built-in strategies against zapret2's function list and the lists and fakes the hub writes.
#[test]
fn every_built_in_strategy_passes_the_static_check_and_names_files_that_exist() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("zapret2");
    common::fake_engine(&root, "", &common::lib_with_functions());
    let engine = Engine::open(&root).unwrap();
    let data = tempfile::tempdir().unwrap();
    let builtin: Vec<_> = strategies::list(data.path())
        .unwrap()
        .into_iter()
        .filter(|s| s.builtin)
        .collect();
    assert!(builtin.len() > 2);
    for strategy in builtin {
        let base = strategy
            .name
            .strip_suffix(strategies::TUN_SUFFIX)
            .filter(|_| strategy.tun)
            .unwrap_or(&strategy.name);
        assert_eq!(
            strategy.flowseal_copy,
            !["general", "general-sni"].contains(&base),
            "{}",
            strategy.name
        );
        let tail = tail(&engine, &strategy.text).unwrap();
        check(&engine, &tail).unwrap_or_else(|err| panic!("{}: {err:#}", strategy.name));
        let paths: Vec<&str> = tail
            .split('"')
            .skip(1)
            .step_by(2)
            .filter(|quoted| Path::new(quoted).is_absolute())
            .collect();
        assert!(paths.len() > 10, "{}: {paths:?}", strategy.name);
        for path in paths {
            assert!(
                Path::new(path).exists(),
                "{} names {path}, which is not there",
                strategy.name
            );
        }
        assert!(
            strategy.text.contains("MIT")
                && (strategy.text.contains("bol-van") || strategy.text.contains("Flowseal")),
            "{}: the source and its license are named",
            strategy.name
        );
    }
}

#[test]
fn files_that_are_not_strategies_are_reported_not_hidden() {
    let home = tempfile::tempdir().unwrap();
    let own = strategies::dir(home.path());
    fs::create_dir_all(&own).unwrap();
    for file in [
        "ok.txt",
        "notes.md",
        "General.txt",
        "имя.txt",
        "no extension",
    ] {
        fs::write(own.join(file), "--wf-tcp-out=443").unwrap();
    }
    let skipped: Vec<String> = strategies::skipped(home.path())
        .into_iter()
        .map(|(file, _)| file)
        .collect();
    assert_eq!(
        skipped,
        ["General.txt", "no extension", "notes.md", "имя.txt"]
    );
    assert_eq!(
        names(home.path()).len(),
        built_in().len() + 1,
        "the built-in ones and ok"
    );
}

#[test]
fn a_file_named_like_a_flowseal_copy_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let own = strategies::dir(home.path());
    fs::create_dir_all(&own).unwrap();
    fs::write(own.join("general (ALT11).txt"), "--wf-tcp-out=443").unwrap();
    let skipped = strategies::skipped(home.path());
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].0, "general (ALT11).txt");
    assert!(skipped[0].1.contains("named like a built-in"));
    assert_eq!(
        names(home.path())
            .iter()
            .filter(|(name, _)| name == "general (ALT11)")
            .count(),
        1
    );
}

#[test]
fn old_strategies_move_into_the_zapret2_folder_without_overwriting() {
    let old = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(old.path().join("a.txt"), "old a").unwrap();
    fs::write(old.path().join("b.txt"), "old b").unwrap();
    fs::write(old.path().join("c.md"), "x").unwrap();
    fs::create_dir_all(strategies::dir(home.path())).unwrap();
    fs::write(strategies::dir(home.path()).join("b.txt"), "new b").unwrap();
    assert_eq!(strategies::migrate(old.path(), home.path()), ["a.txt"]);
    let read = |name: &str| fs::read_to_string(strategies::dir(home.path()).join(name)).unwrap();
    assert_eq!(
        (read("a.txt"), read("b.txt")),
        ("old a".into(), "new b".into())
    );
    assert!(!old.path().join("a.txt").exists() && old.path().join("b.txt").exists());
    assert!(strategies::migrate(&old.path().join("missing"), home.path()).is_empty());
}

#[test]
fn a_flowseal_strategy_maps_to_its_built_in_copy_or_general() {
    assert_eq!(
        strategies::flowseal_copy("general (ALT11)"),
        "zapret2:general (ALT11)"
    );
    assert_eq!(
        strategies::flowseal_copy("GENERAL (fake tls auto)"),
        "zapret2:general (FAKE TLS AUTO)"
    );
    assert_eq!(strategies::flowseal_copy("general"), "zapret2:general");
    assert_eq!(
        strategies::flowseal_copy("general (HUB mine)"),
        "zapret2:general"
    );
}

/// Discord voice: its media ports past 50100 and its STUN range, in every built-in strategy.
#[test]
fn every_built_in_strategy_takes_discord_voice_ports() {
    let data = tempfile::tempdir().unwrap();
    for strategy in strategies::list(data.path()).unwrap() {
        if !strategy.builtin {
            continue;
        }
        let args = args(&strategy.text);
        assert!(!args.contains("50000-50100"), "{}", strategy.name);
        assert!(
            args.contains("19294-19344,50000-65535"),
            "{}: {args}",
            strategy.name
        );
    }
}

/// The TUN twin: the arguments of the strategy it copies with `--wf-raw-filter` in front.
#[cfg(windows)]
#[test]
fn every_built_in_strategy_has_a_tun_twin_that_leaves_the_tunnel_out() {
    let data = tempfile::tempdir().unwrap();
    let all = strategies::list(data.path()).unwrap();
    let bases: Vec<_> = all.iter().filter(|s| s.builtin && !s.tun).collect();
    assert_eq!(bases.len(), 26);
    for base in bases {
        let twin = all
            .iter()
            .find(|s| s.name == format!("{}-tun", base.name))
            .unwrap_or_else(|| panic!("{} has no twin", base.name));
        assert!(twin.builtin && twin.tun && !base.tun);
        assert_eq!(twin.flowseal_copy, base.flowseal_copy);
        let filter = format!("--wf-raw-filter=\"{}\"", strategies::TUN_PLACEHOLDER);
        assert_eq!(args(&twin.text), format!("{filter} {}", args(&base.text)));
    }
    let twin = strategies::find(data.path(), "GENERAL (alt13)-TUN").unwrap();
    assert_eq!(twin.full_name(), "zapret2:general (ALT13)-tun");
}

#[test]
fn a_name_is_for_tun_when_it_ends_in_dash_tun() {
    for (name, tun) in [
        ("general-tun", true),
        ("zapret2:general (ALT13)-tun", true),
        ("alt13-TUN", true),
        ("-tun", false),
        ("general", false),
        ("tun", false),
        ("general-tunnel", false),
    ] {
        assert_eq!(strategies::is_tun(name), tun, "{name}");
    }
}

#[cfg(windows)]
#[test]
fn a_file_named_like_a_tun_twin_is_skipped_and_other_tun_names_are_the_users() {
    let home = tempfile::tempdir().unwrap();
    let own = strategies::dir(home.path());
    fs::create_dir_all(&own).unwrap();
    fs::write(own.join("general (ALT11)-tun.txt"), "--wf-tcp-out=443").unwrap();
    fs::write(own.join("alt13-tun.txt"), "--wf-tcp-out=443").unwrap();
    let skipped = strategies::skipped(home.path());
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].0, "general (ALT11)-tun.txt");
    let mine = strategies::find(home.path(), "alt13-tun").unwrap();
    assert!(!mine.builtin && mine.tun);
    assert!(claim(home.path(), "general-tun", true).is_err());
}

#[test]
fn the_tun_filter_leaves_out_the_known_and_the_found_tunnels() {
    use std::net::IpAddr;
    let known = strategies::tun_filter(&[]);
    assert_eq!(
        known,
        "(ip and (ip.SrcAddr < 172.18.0.0 or ip.SrcAddr > 172.18.0.3) and (ip.DstAddr < 172.18.0.0 or ip.DstAddr > 172.18.0.3) \
         and (ip.SrcAddr < 172.19.0.0 or ip.SrcAddr > 172.19.0.255) and (ip.DstAddr < 172.19.0.0 or ip.DstAddr > 172.19.0.255) \
         and (ip.SrcAddr < 198.18.0.0 or ip.SrcAddr > 198.19.255.255) and (ip.DstAddr < 198.18.0.0 or ip.DstAddr > 198.19.255.255)) \
         or (ipv6 and (ipv6.SrcAddr < fdfe:dcba:9876::0 or ipv6.SrcAddr > fdfe:dcba:9876::ffff:ffff) \
         and (ipv6.DstAddr < fdfe:dcba:9876::0 or ipv6.DstAddr > fdfe:dcba:9876::ffff:ffff))"
    );
    // A WireGuard address and an IPv6 one are added; Throne's own is already covered.
    let found: Vec<IpAddr> = ["10.8.0.2", "172.19.0.1", "fd00:1::2"]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
    let filter = strategies::tun_filter(&found);
    assert!(
        filter.contains("ip.SrcAddr != 10.8.0.2 and ip.DstAddr != 10.8.0.2)"),
        "{filter}"
    );
    assert!(
        filter.contains("ipv6.SrcAddr != fd00:1::2 and ipv6.DstAddr != fd00:1::2)"),
        "{filter}"
    );
    assert_eq!(filter.matches("172.19.0.1").count(), 0, "{filter}");
}

#[test]
fn the_runtime_fills_the_tun_placeholder_and_keeps_other_lines() {
    let tail = "--wf-raw-filter=\"%tun_filter%\" --wf-tcp-out=443";
    let filled = strategies::runtime(tail);
    assert!(filled.starts_with("--wf-raw-filter=\"(ip and "), "{filled}");
    assert!(filled.ends_with("\" --wf-tcp-out=443"), "{filled}");
    assert_eq!(strategies::runtime("--wf-tcp-out=443"), "--wf-tcp-out=443");
}
