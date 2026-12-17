// SPDX-License-Identifier: GPL-2.0
#include "log.hpp"
#include "netlink.hpp"
#include "syncer.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <sys/stat.h>

namespace {

void print_usage(const char *prog) {
  std::fprintf(
      stderr,
      "usage: %s [options] [command]\n"
      "commands:\n"
      "  (default)                run background sync daemon\n"
      "  --once                   sync once and exit\n"
      "  ping                     check tosya netlink v9 connectivity\n"
      "  status                   print tosya kernel status\n"
      "  refresh                  trigger KAUX_CMD_REFRESH\n"
      "  explain CALLER TARGET    explain one (caller, target) hiding "
      "decision\n"
      "  list CALLER              list all packages hidden from CALLER\n"
      "options:\n"
      "  --config PATH            override HMA/HMA-OSS config.json path\n"
      "  --packages PATH          override packages.xml path\n"
      "  --users-dir PATH         override /data/system/users directory\n"
      "  --app-root PATH          override /data/app directory\n"
      "  --state-dir PATH         directory for .token and sync.lock\n"
      "  --log PATH               rotating log file path (256 KiB cap)\n"
      "  --status-prop PATH       module.prop whose description= is updated\n"
      "  --quiet                  do not mirror log lines to stderr\n"
      "  --verbose                enable debug logging\n",
      prog);
}

} // namespace

int main(int argc, char **argv) {
  ::umask(022);

  tosya_sync::SyncOptions opts;
  bool mirror_stderr = true;
  std::string cmd;
  std::string arg1;
  std::string arg2;

  for (int i = 1; i < argc; ++i) {
    const std::string_view a = argv[i];
    auto need_val = [&](const char *flag) -> const char * {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "tosya-sync: missing value for %s\n", flag);
        return nullptr;
      }
      return argv[++i];
    };

    if (a == "--once") {
      opts.once = true;
    } else if (a == "--quiet") {
      opts.quiet = true;
      mirror_stderr = false;
    } else if (a == "--verbose") {
      opts.verbose = true;
    } else if (a == "--config") {
      const char *v = need_val("--config");
      if (!v)
        return 2;
      opts.config_override = v;
    } else if (a == "--packages") {
      const char *v = need_val("--packages");
      if (!v)
        return 2;
      opts.packages_xml = v;
    } else if (a == "--users-dir") {
      const char *v = need_val("--users-dir");
      if (!v)
        return 2;
      opts.users_dir = v;
    } else if (a == "--app-root") {
      const char *v = need_val("--app-root");
      if (!v)
        return 2;
      opts.app_root = v;
    } else if (a == "--state-dir") {
      const char *v = need_val("--state-dir");
      if (!v)
        return 2;
      opts.state_dir = v;
    } else if (a == "--log") {
      const char *v = need_val("--log");
      if (!v)
        return 2;
      opts.log_path = v;
    } else if (a == "--status-prop") {
      const char *v = need_val("--status-prop");
      if (!v)
        return 2;
      opts.status_prop_path = v;
    } else if (a == "-h" || a == "--help") {
      print_usage(argc > 0 ? argv[0] : "tosya-sync");
      return 0;
    } else if (a == "ping" || a == "status" || a == "refresh") {
      cmd = std::string(a);
    } else if (a == "explain" || a == "--explain") {
      if (i + 2 >= argc) {
        print_usage(argc > 0 ? argv[0] : "tosya-sync");
        return 2;
      }
      cmd = "explain";
      arg1 = argv[++i];
      arg2 = argv[++i];
    } else if (a == "list" || a == "--list") {
      if (i + 1 >= argc) {
        print_usage(argc > 0 ? argv[0] : "tosya-sync");
        return 2;
      }
      cmd = "list";
      arg1 = argv[++i];
    } else {
      std::fprintf(stderr, "tosya-sync: unknown argument '%s'\n", argv[i]);
      print_usage(argc > 0 ? argv[0] : "tosya-sync");
      return 2;
    }
  }

  tosya_sync::Logger log;
  log.configure(opts.log_path.string(), mirror_stderr, opts.verbose);

  tosya_sync::NetlinkClient nl;
  if (cmd == "ping")
    return nl.ping() ? 0 : 1;
  if (cmd == "refresh") {
    if (!nl.refresh()) {
      std::fprintf(stderr, "tosya-sync: refresh failed (errno=%d: %s)\n",
                   nl.last_errno(), std::strerror(nl.last_errno()));
      return 1;
    }
    return 0;
  }

  tosya_sync::Syncer syncer(opts, nl, log);
  if (cmd == "status")
    return syncer.cmd_status();
  if (cmd == "explain")
    return syncer.cmd_explain(arg1, arg2);
  if (cmd == "list")
    return syncer.cmd_list(arg1);
  if (opts.once)
    return syncer.run_once();
  return syncer.run_daemon();
}
