"""How the servers in the comparison are started: one process tree each, on two cores, with settings made for speed.

Every server forwards / to the application and serves /files/ from a folder, if it can serve files at all. With `s.rules`
it checks every request with the firewall that exists for it. A server runs from the unpacked official image in the folder
IMAGES (see images.sh), or from the PATH.
"""
import json
import os
import shlex
import shutil
from pathlib import Path

IMAGES = Path(os.environ.get("IMAGES", "/nowhere"))


def program(name, path):
    """The command for a program: inside its unpacked image, or as it is installed here. None when it is missing."""
    if (IMAGES / name / path.lstrip("/")).exists():
        return ["chroot", str(IMAGES / name), path]
    return [os.environ.get(name.upper(), "")] if os.environ.get(name.upper()) else [found] if (found := shutil.which(name)) else None


#: Without folders of its own, an nginx or Angie takes over those that are built into it, and whoever it runs as becomes their owner. A
#: server that is at work on this machine with the same folders could not write there any more.
TEMPORARY = " ".join(f"{kind}_temp_path {kind};" for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))


def nginx_family(command, s):
    forward = 'proxy_pass http://application; proxy_http_version 1.1; proxy_set_header Connection "";'
    load = f"load_module {s.module};" if s.rules else ""
    guard = f"modsecurity on; modsecurity_rules_file {s.rules};" if s.rules else ""
    (s.folder / "nginx.conf").write_text(
        f"{load} user root; worker_processes {s.workers}; daemon off; pid nginx.pid; error_log error.log crit;\n"
        "worker_rlimit_nofile 65536; events { worker_connections 16384; }\n"
        f"http {{ {TEMPORARY} access_log off; sendfile on; tcp_nopush on; keepalive_requests 1000000000;\n"
        "open_file_cache max=1000 inactive=60s;\n"
        f"upstream application {{ server 127.0.0.1:{s.application}; keepalive 256; keepalive_requests 1000000000; }}\n"
        f"server {{ listen 127.0.0.1:{s.port} reuseport backlog=4096; {guard} location / {{ {forward} }}\n"
        f"location /files/ {{ alias {s.www}/; }} }} }}\n"
    )
    return [*command, "-p", f"{s.folder}/", "-c", f"{s.folder}/nginx.conf", "-e", f"{s.folder}/error.log"]


def h2o(command, s):
    """H2O reads YAML, and JSON is YAML."""
    paths = {
        "/files/": {"file.dir": str(s.www)},
        "/": {"proxy.reverse.url": f"http://127.0.0.1:{s.application}/"},
    }
    settings = {
        "user": "root",
        "num-threads": s.workers,
        "max-connections": 16384,
        "listen": {"host": "127.0.0.1", "port": s.port},
        "hosts": {"default": {"paths": paths}},
    }
    (s.folder / "h2o.yaml").write_text(json.dumps(settings))
    return [*command, "-c", f"{s.folder}/h2o.yaml"]


def together(beside, port, command):
    """Starts a firewall that is a program of its own, and the server when it answers. Before that it has to read the rules."""
    ready = f"until (: < /dev/tcp/127.0.0.1/{port}) 2> /dev/null; do sleep 0.1; done"
    return ["bash", "-c", f"{shlex.join(beside)} & {ready}; exec {shlex.join(command)}"]


def haproxy(command, s):
    check = agent = ""
    if s.rules:
        # Coraza is a program next to HAProxy, which asks it about every request. Set up as its makers show it.
        check = (
            f" filter spoe engine coraza config {s.folder}/coraza.cfg\n http-request set-var(txn.coraza.app) str(bench)\n"
            " http-request send-spoe-group coraza coraza-req\n"
            " http-request deny deny_status 403 if { var(txn.coraza.action) -m str deny }\n"
            " http-request deny deny_status 500 if { var(txn.coraza.error) -m int gt 0 }\n"
        )
        agent = f"backend agent\n mode tcp\n server s 127.0.0.1:{s.port + 1000}\n"
        (s.folder / "coraza.cfg").write_text(
            "[coraza]\nspoe-agent coraza-agent\n groups coraza-req\n option var-prefix coraza\n option set-on-error error\n"
            " timeout hello 2s\n timeout idle 2m\n timeout processing 5s\n use-backend agent\nspoe-message coraza-req\n"
            " args app=var(txn.coraza.app) src-ip=src src-port=src_port dst-ip=dst dst-port=dst_port method=method path=path"
            " query=query version=req.ver headers=req.hdrs body=req.body exportRuleIDs=bool(false)\n"
            "spoe-group coraza-req\n messages coraza-req\n"
        )
        log = {"log_level": "error", "log_file": "/dev/stdout", "log_format": "json"}
        guard = {"name": "bench", "directives": f"Include {s.rules}", "response_check": False, "transaction_ttl_ms": 60000, **log}
        settings = {"bind": f"127.0.0.1:{s.port + 1000}", "default_application": "bench", "applications": [guard], **log}
        (s.folder / "agent.yaml").write_text(json.dumps(settings))
    (s.folder / "haproxy.cfg").write_text(
        f"global\n nbthread {s.workers}\n tune.bufsize 65536\n maxconn 20000\n"
        "defaults\n mode http\n timeout connect 1s\n timeout client 60s\n timeout server 60s\n http-reuse always\n"
        f"frontend f\n bind 127.0.0.1:{s.port}\n{check} default_backend b\n"
        f"backend b\n server s 127.0.0.1:{s.application}\n{agent}"
    )
    command = [*command, "-db", "-f", f"{s.folder}/haproxy.cfg"]
    if s.rules:
        beside = [*program("coraza-spoa", "/coraza-spoa"), "-config", f"{s.folder}/agent.yaml"]
        command = together(beside, s.port + 1000, command)
    return command


def caddy(command, s):
    order = " order coraza_waf first\n" if s.rules else ""
    guard = f" coraza_waf {{\n  directives `Include {s.rules}`\n }}\n" if s.rules else ""
    (s.folder / "Caddyfile").write_text(
        f"{{\n admin off\n auto_https off\n persist_config off\n{order}}}\nhttp://:{s.port} {{\n bind 127.0.0.1\n{guard}"
        f" handle_path /files/* {{\n  root * {s.www}\n  file_server\n }}\n"
        f" handle {{\n  reverse_proxy 127.0.0.1:{s.application} {{\n"
        "   transport http {\n    keepalive_idle_conns_per_host 256\n   }\n  }\n }\n}\n"
    )
    return [*command, "run", "--config", f"{s.folder}/Caddyfile", "--adapter", "caddyfile"]


def traefik(command, s):
    service = {"loadBalancer": {"serversTransport": "fast", "servers": [{"url": f"http://127.0.0.1:{s.application}"}]}}
    http = {
        "routers": {"all": {"rule": "PathPrefix(`/`)", "service": "application"}},
        "services": {"application": service},
        "serversTransports": {"fast": {"maxIdleConnsPerHost": 256}},
    }
    if s.rules:
        http["routers"]["all"]["middlewares"] = ["guard"]
        http["middlewares"] = {"guard": {"plugin": {"coraza": {"directives": [f"Include {s.rules}"]}}}}
    (s.folder / "routes.yaml").write_text(json.dumps({"http": http}))
    options = {
        "entrypoints.web.address": f"127.0.0.1:{s.port}",
        "providers.file.filename": f"{s.folder}/routes.yaml",
        "experimental.fastproxy": "true",
        "global.checknewversion": "false",
        "global.sendanonymoususage": "false",
        "log.level": "ERROR",
    }
    if s.rules:
        options["experimental.localplugins.coraza.modulename"] = "github.com/jcchavezs/coraza-http-wasm-traefik"
        options["experimental.localplugins.coraza.settings.mounts"] = str(s.rules.parent)
    return [*command, *(f"--{name}={value}" for name, value in options.items())]


def envoy(command, s):
    def address(port):
        return {"socket_address": {"address": "127.0.0.1", "port_value": port}}

    def typed(name, kind, **settings):
        return {"name": name, "typed_config": {"@type": f"type.googleapis.com/envoy.extensions.filters.{kind}", **settings}}

    router = typed("envoy.filters.http.router", "http.router.v3.Router", dynamic_stats=False)
    filters = [router]
    if s.rules:
        guard = {"directives": {"all": {"simple_directives": [f"Include {s.rules}"]}}, "default_directive": "all"}
        plugin = {"@type": "type.googleapis.com/xds.type.v3.TypedStruct", "value": {**guard, "use_re2": True, "use_libinjection": True}}
        names = {"library_id": "coraza-waf", "library_path": "/coraza.so", "plugin_name": "coraza-waf"}
        filters.insert(0, typed("envoy.filters.http.golang", "http.golang.v3alpha.Config", **names, plugin_config=plugin))
    routes = [{"match": {"prefix": "/"}, "route": {"cluster": "application"}}]
    manager = typed(
        "envoy.filters.network.http_connection_manager",
        "network.http_connection_manager.v3.HttpConnectionManager",
        stat_prefix="f",
        generate_request_id=False,
        route_config={"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": routes}]},
        http_filters=filters,
    )
    limits = {"max_connections": 100000, "max_pending_requests": 100000, "max_requests": 100000}
    endpoints = [{"lb_endpoints": [{"endpoint": {"address": address(s.application)}}]}]
    cluster = {
        "name": "application",
        "connect_timeout": "1s",
        "circuit_breakers": {"thresholds": [limits]},
        "load_assignment": {"cluster_name": "application", "endpoints": endpoints},
    }
    listener = {"address": address(s.port), "enable_reuse_port": True, "filter_chains": [{"filters": [manager]}]}
    settings = {"static_resources": {"listeners": [listener], "clusters": [cluster]}}
    (s.folder / "envoy.json").write_text(json.dumps(settings))
    return [*command, "-c", f"{s.folder}/envoy.json", "--concurrency", str(s.workers), "--disable-hot-restart", "-l", "off"]


def varnish(command, s):
    """Varnish keeps every answer in its cache, which is what it is for."""
    (s.folder / "default.vcl").write_text(
        f'vcl 4.1; backend default {{ .host = "127.0.0.1"; .port = "{s.application}"; }}\n'
        "sub vcl_backend_response { set beresp.ttl = 1h; }\n"
    )
    options = ["-p", "thread_pools=2", "-p", "thread_pool_min=200", "-s", "malloc,256m"]
    return [*command, "-F", "-a", f"127.0.0.1:{s.port}", "-f", f"{s.folder}/default.vcl", "-n", f"{s.folder}/run", "-T", "none", *options]


def apache(command, s):
    modules = "mpm_event unixd authz_core alias proxy proxy_http".split() + (["unique_id", "security2"] if s.rules else [])
    (s.folder / "httpd.conf").write_text(
        "".join(f"LoadModule {m}_module modules/mod_{m}.so\n" for m in modules)
        + f"ServerName localhost\nListen 127.0.0.1:{s.port}\nPidFile {s.folder}/pid\nErrorLog {s.folder}/error.log\nLogLevel crit\n"
        # The fastest of six ways to split it up. With fewer threads in a process it drops a connection now and then.
        f"ServerLimit {2 * s.workers}\nStartServers {2 * s.workers}\nMaxRequestWorkers {128 * s.workers}\n"
        f"ThreadLimit 64\nThreadsPerChild 64\nMinSpareThreads 1\nMaxSpareThreads {128 * s.workers}\n"
        "AsyncRequestWorkerFactor 32\nMaxKeepAliveRequests 0\nKeepAliveTimeout 60\nEnableSendfile On\n"
        f'ProxyPass "/files" "!"\nProxyPass "/" "http://127.0.0.1:{s.application}/" enablereuse=on keepalive=On\n'
        f'Alias "/files" "{s.www}"\n<Directory "{s.www}">\nRequire all granted\n</Directory>\n'
        + (f"Include {s.rules}\n" if s.rules else "")
    )
    return [*command, "-D", "FOREGROUND", "-f", f"{s.folder}/httpd.conf"]


def lighttpd(command, s):
    (s.folder / "lighttpd.conf").write_text(
        'server.modules = ("mod_alias", "mod_proxy")\n'
        f'server.port = {s.port}\nserver.bind = "127.0.0.1"\nserver.document-root = "{s.www}"\n'
        f"server.max-worker = {s.workers}\nserver.max-connections = 16384\nserver.max-fds = 40000\n"
        f'server.max-keep-alive-requests = 0\nserver.errorlog = "{s.folder}/error.log"\nserver.feature-flags = ("server.h2proto" => "disable")\n'
        f'$HTTP["url"] =~ "^/files/" {{ alias.url = ("/files/" => "{s.www}/") }}\n'
        f'else {{ proxy.server = ("" => (("host" => "127.0.0.1", "port" => {s.application}))) }}\n'
    )
    return [*command, "-D", "-f", f"{s.folder}/lighttpd.conf"]


def litespeed(command, s):
    """OpenLiteSpeed reads its settings from its own folder, so the image gets a copy of them in memory."""
    conf = IMAGES / "openlitespeed/usr/local/lsws/conf"
    guard = f"module mod_security {{\n modsecurity on\n modsecurity_rules_file {s.rules}\n ls_enabled 1\n}}\n" if s.rules else ""
    (conf / "httpd_config.conf").write_text(
        "serverName bench\nuser nobody\ngroup nogroup\npriority 0\n"
        f"httpdWorkers {s.workers}\nenableChroot 0\ninMemBufSize 60M\nswappingDir /tmp/swap\nmime conf/mime.properties\n"
        f"errorlog {s.folder}/error.log {{\n logLevel ERROR\n debugLevel 0\n rollingSize 10M\n}}\n"
        "tuning {\n maxConnections 16384\n connTimeout 300\n maxKeepAliveReq 1000000000\n keepAliveTimeout 60\n"
        " maxCachedFileSize 65536\n totalInMemCacheSize 64M\n maxMMapFileSize 1M\n totalMMapCacheSize 64M\n useSendfile 1\n"
        " enableGzipCompress 0\n enableBrCompress 0\n}\n"
        f"extprocessor application {{\n type proxy\n address http://127.0.0.1:{s.application}\n maxConns 256\n pcKeepAliveTimeout 60\n"
        " initTimeout 60\n retryTimeout 0\n respBuffer 0\n}\n"
        f"virtualhost bench {{\n vhRoot {s.folder}/\n configFile {s.folder}/vhost.conf\n allowSymbolLink 1\n enableScript 0\n restrained 0\n}}\n"
        f"listener web {{\n address 127.0.0.1:{s.port}\n reusePort 1\n secure 0\n map bench *\n}}\n{guard}"
    )
    (s.folder / "vhost.conf").write_text(
        f"docRoot {s.www}/\ncontext /files/ {{\n type static\n location {s.www}/\n allowBrowse 1\n}}\n"
        "context / {\n type proxy\n handler application\n addDefaultCharset off\n}\n"
    )
    return [*command, "-n"]


def pingora(command, s):
    (s.folder / "pingora.yaml").write_text(f"version: 1\nthreads: {s.workers}\nupstream_keepalive_pool_size: 256\n")
    where = [f"LISTEN=127.0.0.1:{s.port}", f"APPLICATION=127.0.0.1:{s.application}"]
    return ["env", *where, *command, "-c", f"{s.folder}/pingora.yaml"]


def zentinel(command, s):
    """Zentinel is built on Pingora. Its firewall is a program beside it that it asks about every request, as its makers show it."""
    command = ["chroot", "--userspec=65534:65534", *command[1:]]
    agent = asks = ""
    if s.rules:
        agent = (
            f'agents {{\n agent "rules" type="waf" {{\n  grpc "http://127.0.0.1:{s.port + 1000}"\n  events "request_headers"\n  timeout-ms 5000\n }}\n}}\n'
            'filters {\n filter "rules" {\n  type "agent"\n  agent "rules"\n  failure-mode "closed"\n }\n}\n'
        )
        asks = '  filters "rules"\n'
    (s.folder / "zentinel.kdl").write_text(
        f"system {{\n worker-threads {s.workers}\n}}\n"
        f'listeners {{\n listener "web" {{\n  address "127.0.0.1:{s.port}"\n  protocol "http"\n }}\n}}\n{agent}'
        f'routes {{\n route "all" {{\n  matches {{\n   path-prefix "/"\n  }}\n  upstream "application"\n{asks} }}\n}}\n'
        f'upstreams {{\n upstream "application" {{\n  target "127.0.0.1:{s.application}"\n }}\n}}\n'
        'observability {\n logging {\n  level "error"\n }\n}\n'
    )
    command = [*command, "-c", f"{s.folder}/zentinel.kdl"]
    if s.rules:
        beside = [*command[:3], "/usr/local/bin/zentinel-zentinelsec-agent", "--grpc-address", f"127.0.0.1:{s.port + 1000}", "--rules", str(s.rules)]
        command = together(beside, s.port + 1000, command)
    return command


#: name: (image or program, path in the image, how it is set up, whether it serves files)
SERVERS = {
    "Angie": ("angie", "/usr/sbin/angie", nginx_family, True),
    "nginx": ("nginx", "/usr/sbin/nginx", nginx_family, True),
    "OpenResty": ("openresty", "/usr/local/openresty/nginx/sbin/nginx", nginx_family, True),
    "H2O": ("h2o", "/usr/local/bin/h2o", h2o, True),
    "HAProxy": ("haproxy", "/usr/local/sbin/haproxy", haproxy, False),
    "Envoy": ("envoy", "/usr/local/bin/envoy", envoy, False),
    "Pingora": ("pingora", "/usr/local/bin/pingora", pingora, False),
    "Zentinel": ("zentinel", "/usr/local/bin/zentinel", zentinel, False),
    "Caddy": ("caddy", "/usr/bin/caddy", caddy, True),
    "Traefik": ("traefik", "/usr/local/bin/traefik", traefik, False),
    "Apache": ("httpd", "/usr/local/apache2/bin/httpd", apache, True),
    "lighttpd": ("lighttpd", "/usr/local/sbin/lighttpd", lighttpd, True),
    "OpenLiteSpeed": ("openlitespeed", "/usr/local/lsws/bin/openlitespeed", litespeed, True),
    "Varnish": ("varnish", "/usr/sbin/varnishd", varnish, False),
}

#: The servers that can check requests with the OWASP rules: (image or program, path in the image, how it is set up, its firewall,
#: the settings in IMAGES/rules it starts from, its module). We know of none for H2O and lighttpd. Varnish
#: has an old one that we have not tested. Pingora is a library, and Zentinel is built on it.
FIREWALLS = {
    "Angie": ("angie", "/usr/sbin/angie", nginx_family, "ModSecurity 3", "modsecurity", "/usr/lib/angie/modules/ngx_http_modsecurity_module.so"),
    "nginx": ("nginx-crs", "/usr/sbin/nginx", nginx_family, "ModSecurity 3", "modsecurity", "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so"),
    "OpenResty": ("openresty-crs", "/usr/local/openresty/nginx/sbin/nginx", nginx_family, "ModSecurity 3", "modsecurity", "/modsecurity.so"),
    "OpenLiteSpeed": ("openlitespeed", "/usr/local/lsws/bin/openlitespeed", litespeed, "ModSecurity 3", "modsecurity", ""),
    "Apache": ("httpd-crs", "/usr/local/apache2/bin/httpd", apache, "ModSecurity 2", "modsecurity", ""),
    "HAProxy": ("haproxy", "/usr/local/sbin/haproxy", haproxy, "Coraza, a program beside it", "coraza", ""),
    "Envoy": ("envoy-contrib", "/usr/local/bin/envoy", envoy, "Coraza", "coraza", ""),
    "Zentinel": ("zentinel", "/usr/local/bin/zentinel", zentinel, "ZentinelSec, a program beside it", "modsecurity", ""),
    "Caddy": ("caddy-coraza", "/usr/bin/caddy", caddy, "Coraza", "coraza", ""),
    "Traefik": ("traefik", "/usr/local/bin/traefik", traefik, "Coraza, as WebAssembly", "coraza-old", ""),
}
