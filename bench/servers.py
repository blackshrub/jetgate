"""How the servers in the comparison are started: one process tree each, with settings made for speed.

Each gets as many workers or threads as it has cores. The Go programs take the number from the cores they may use.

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
#: How many idle connections to the application a server keeps for each worker, if it counts them for all workers together.
KEPT = 128
JETGATE_ONLY = "--jetgate-only"


def competitors(chosen, field):
    """Keep the application and rule sources available even when comparing only jetgate."""
    return () if chosen == [JETGATE_ONLY] else chosen or field


def kept(s):
    """The same for the whole server, and never fewer than the test opens."""
    return max(KEPT * s.workers, s.connections)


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
    # Room for a whole answer of 64 KB, which otherwise goes through a file or in pieces of 8 KB.
    large = "proxy_buffer_size 16k; proxy_buffers 8 32k; proxy_busy_buffers_size 64k;"
    load = f"load_module {s.module};" if s.rules else ""
    guard = f"modsecurity on; modsecurity_rules_file {s.rules};" if s.rules else ""
    listen, store = f"listen 127.0.0.1:{s.port} reuseport backlog=4096;", ""
    if s.tls:
        listen = f"listen 127.0.0.1:{s.port} ssl reuseport backlog=4096; http2 on; ssl_certificate {s.tls.cert}; ssl_certificate_key {s.tls.key};"
        listen += f" listen 127.0.0.1:{s.port} quic reuseport; http3 on; quic_gso on;" if s.quic else ""
    if s.cache:
        store = f"proxy_cache_path {s.folder}/cache levels=1:2 keys_zone=answers:32m max_size=256m inactive=1h use_temp_path=off;\n"
        forward += " proxy_cache answers; proxy_cache_lock on;"
    (s.folder / "nginx.conf").write_text(
        f"{load} user root; worker_processes {s.workers}; daemon off; pid nginx.pid; error_log error.log crit;\n"
        "worker_rlimit_nofile 65536; events { worker_connections 16384; }\n"
        f"http {{ {TEMPORARY} access_log off; keepalive_requests 1000000000;\n"
        "open_file_cache max=1000 inactive=60s;\n"
        f"{store}upstream application {{ server 127.0.0.1:{s.application}; keepalive {max(256, s.connections)}; keepalive_requests 1000000000; }}\n"
        # What each size is fastest with. With sendfile and tcp_nopush, one in a hundred answers of 64 KB would come 40 ms late.
        f"server {{ {listen} {guard} location / {{ {forward} }} location /64k {{ sendfile on; {large} {forward} }}\n"
        f"location /files/ {{ alias {s.www}/; }} location /files/64k {{ sendfile on; alias {s.www}/64k; }} }} }}\n"
    )
    return [*command, "-p", f"{s.folder}/", "-c", f"{s.folder}/nginx.conf", "-e", f"{s.folder}/error.log"]


def h2o(command, s):
    """H2O reads YAML, and JSON is YAML."""
    paths = {
        "/files/": {"file.dir": str(s.www)},
        "/": {"proxy.reverse.url": f"http://127.0.0.1:{s.application}/"},
    }
    listen = [{"host": "127.0.0.1", "port": s.port}]
    if s.tls:
        # Without a second process for the key, which would make each new connection slower.
        listen[0]["ssl"] = {"certificate-file": str(s.tls.cert), "key-file": str(s.tls.key), "neverbleed": "OFF"}
        listen += [{**listen[0], "type": "quic"}] if s.quic else []
    settings = {
        "user": "root",
        "num-threads": s.workers,
        "max-connections": 16384,
        "listen": listen,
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
    bind, store = f" bind 127.0.0.1:{s.port}\n", ""
    if s.tls:
        bind = f" bind 127.0.0.1:{s.port} ssl crt {s.tls.both} alpn h2,http/1.1\n"
        bind += f" bind quic4@127.0.0.1:{s.port} ssl crt {s.tls.both} alpn h3\n" if s.quic else ""
    if s.cache:
        store = "cache answers\n total-max-size 256\n max-object-size 1000000\n max-age 3600\n"
        check += " http-request cache-use answers\n http-response cache-store answers\n"
    # Its manual says so for networks that are as fast as this one.
    pacing = " tune.quic.fe.tx.pacing off\n" if s.quic else ""
    (s.folder / "haproxy.cfg").write_text(
        f"global\n nbthread {s.workers}\n tune.bufsize {131072 if s.cache else 65536}\n maxconn 20000\n{pacing}"
        "defaults\n mode http\n timeout connect 1s\n timeout client 60s\n timeout server 60s\n http-reuse always\n"
        f"{store}frontend f\n{bind}{check} default_backend b\n"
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
    site = f"https://:{s.port}" if s.tls else f"http://:{s.port}"
    guard += f" tls {s.tls.cert} {s.tls.key}\n" if s.tls else ""
    (s.folder / "Caddyfile").write_text(
        f"{{\n admin off\n auto_https off\n persist_config off\n{order}}}\n{site} {{\n bind 127.0.0.1\n{guard}"
        f" handle_path /files/* {{\n  root * {s.www}\n  file_server\n }}\n"
        f" handle {{\n  reverse_proxy 127.0.0.1:{s.application} {{\n"
        f"   transport http {{\n    keepalive_idle_conns_per_host {kept(s)}\n   }}\n  }}\n }}\n}}\n"
    )
    return [*command, "run", "--config", f"{s.folder}/Caddyfile", "--adapter", "caddyfile"]


def traefik(command, s):
    service = {"loadBalancer": {"serversTransport": "fast", "servers": [{"url": f"http://127.0.0.1:{s.application}"}]}}
    http = {
        "routers": {"all": {"rule": "PathPrefix(`/`)", "service": "application"}},
        "services": {"application": service},
        "serversTransports": {"fast": {"maxIdleConnsPerHost": kept(s)}},
    }
    if s.rules:
        http["routers"]["all"]["middlewares"] = ["guard"]
        http["middlewares"] = {"guard": {"plugin": {"coraza": {"directives": [f"Include {s.rules}"]}}}}
    routes = {"http": http}
    if s.tls:
        own = {"certFile": str(s.tls.cert), "keyFile": str(s.tls.key)}
        routes["tls"] = {"certificates": [own], "stores": {"default": {"defaultCertificate": own}}}
    (s.folder / "routes.yaml").write_text(json.dumps(routes))
    options = {
        "entrypoints.web.address": f"127.0.0.1:{s.port}",
        "providers.file.filename": f"{s.folder}/routes.yaml",
        "experimental.fastproxy": "true",
        "global.checknewversion": "false",
        "global.sendanonymoususage": "false",
        "log.level": "ERROR",
    }
    if s.tls:
        options["entrypoints.web.http.tls"] = "true"
        options["entrypoints.web.http3"] = str(s.quic).lower()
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

    def manager(**codec):
        return typed(
            "envoy.filters.network.http_connection_manager",
            "network.http_connection_manager.v3.HttpConnectionManager",
            stat_prefix="f",
            generate_request_id=False,
            route_config={"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": routes}]},
            http_filters=filters,
            **codec,
        )

    limits = {"max_connections": 100000, "max_pending_requests": 100000, "max_requests": 100000}
    endpoints = [{"lb_endpoints": [{"endpoint": {"address": address(s.application)}}]}]
    cluster = {
        "name": "application",
        "connect_timeout": "1s",
        "circuit_breakers": {"thresholds": [limits]},
        "load_assignment": {"cluster_name": "application", "endpoints": endpoints},
    }
    listener = {"address": address(s.port), "enable_reuse_port": True, "filter_chains": [{"filters": [manager()]}]}
    listeners = [listener]
    if s.tls:
        files = {"certificate_chain": {"filename": str(s.tls.cert)}, "private_key": {"filename": str(s.tls.key)}}
        secure = {"common_tls_context": {"tls_certificates": [files], "alpn_protocols": ["h2", "http/1.1"]}}
        kind = "type.googleapis.com/envoy.extensions.transport_sockets"
        listener["filter_chains"][0]["transport_socket"] = {"name": "tls", "typed_config": {"@type": f"{kind}.tls.v3.DownstreamTlsContext", **secure}}
        if s.quic:
            quic = {"downstream_tls_context": {"common_tls_context": {"tls_certificates": [files], "alpn_protocols": ["h3"]}}}
            chain = {
                "filters": [manager(codec_type="HTTP3", http3_protocol_options={})],
                "transport_socket": {"name": "quic", "typed_config": {"@type": f"{kind}.quic.v3.QuicDownstreamTransport", **quic}},
            }
            where = {"socket_address": {**address(s.port)["socket_address"], "protocol": "UDP"}}
            listeners.append({"address": where, "enable_reuse_port": True, "udp_listener_config": {"quic_options": {}}, "filter_chains": [chain]})
    settings = {"static_resources": {"listeners": listeners, "clusters": [cluster]}}
    (s.folder / "envoy.json").write_text(json.dumps(settings))
    return [*command, "-c", f"{s.folder}/envoy.json", "--concurrency", str(s.workers), "--disable-hot-restart", "-l", "off"]


def varnish(command, s):
    """Varnish answers from its cache only where all the others do as well. Elsewhere it asks the application for each request, as they do.

    Its threads and its cache grow with the cores.
    """
    how = "sub vcl_backend_response { set beresp.ttl = 1h; }" if s.cache else "sub vcl_recv { return (pass); }"
    (s.folder / "default.vcl").write_text(
        f'vcl 4.1; backend default {{ .host = "127.0.0.1"; .port = "{s.application}"; }}\n'
        f"{how}\n"
    )
    listen = ["-a", f"127.0.0.1:{s.port}"]
    if s.tls:
        (s.folder / "tls.cfg").write_text(
            f'frontend = {{\n host = "127.0.0.1"\n port = "{s.port}"\n}}\npem-file = "{s.tls.both}"\n'
        )
        listen = ["-A", f"{s.folder}/tls.cfg", "-p", "feature=+http2"]
    options = ["-p", f"thread_pools={s.workers}", "-p", "thread_pool_min=200", "-p", f"thread_pool_max={max(5000, 2 * s.connections // s.workers)}", "-s", f"malloc,{128 * s.workers}m"]
    return [*command, "-F", *listen, "-f", f"{s.folder}/default.vcl", "-n", f"{s.folder}/run", "-T", "none", *options]


def apache(command, s):
    # One thread for each request that runs, 64 in a process.
    processes = max(2 * s.workers, -(-s.connections // 64))
    modules = "mpm_event unixd authz_core alias proxy proxy_http".split() + (["unique_id", "security2"] if s.rules else [])
    extra = ""
    if s.tls:
        modules += ["ssl", "http2"]
        extra += f"SSLEngine on\nSSLCertificateFile {s.tls.cert}\nSSLCertificateKeyFile {s.tls.key}\nSSLSessionCache none\nProtocols h2 http/1.1\n"
    if s.cache:
        modules += ["cache", "cache_disk"]
        (s.folder / "cache").mkdir(mode=0o777)
        (s.folder / "cache").chmod(0o777)
        extra += f"CacheRoot {s.folder}/cache\nCacheEnable disk /\nCacheQuickHandler on\nCacheLock on\nCacheLockPath {s.folder}/lock\n"
    (s.folder / "httpd.conf").write_text(
        "".join(f"LoadModule {m}_module modules/mod_{m}.so\n" for m in modules)
        + f"ServerName localhost\nListen 127.0.0.1:{s.port}\nPidFile {s.folder}/pid\nErrorLog {s.folder}/error.log\nLogLevel crit\n"
        # The fastest of six ways to split it up. With fewer threads in a process it drops a connection now and then.
        f"ServerLimit {processes}\nStartServers {processes}\nMaxRequestWorkers {64 * processes}\n"
        f"ThreadLimit 64\nThreadsPerChild 64\nMinSpareThreads 1\nMaxSpareThreads {64 * processes}\n"
        "AsyncRequestWorkerFactor 32\nMaxKeepAliveRequests 0\nKeepAliveTimeout 60\nEnableSendfile On\nProxyIOBufferSize 65536\n"
        f'ProxyPass "/files" "!"\nProxyPass "/" "http://127.0.0.1:{s.application}/" enablereuse=on keepalive=On\n'
        f'Alias "/files" "{s.www}"\n<Directory "{s.www}">\nRequire all granted\n</Directory>\n'
        + extra
        + (f"Include {s.rules}\n" if s.rules else "")
    )
    return [*command, "-D", "FOREGROUND", "-f", f"{s.folder}/httpd.conf"]


def lighttpd(command, s):
    tls = ("", 'server.feature-flags = ("server.h2proto" => "disable")\n')
    if s.tls:
        tls = (', "mod_openssl", "mod_h2"', f'ssl.engine = "enable"\nssl.pemfile = "{s.tls.cert}"\nssl.privkey = "{s.tls.key}"\n')
    (s.folder / "lighttpd.conf").write_text(
        f'server.modules = ("mod_alias", "mod_proxy"{tls[0]})\n{tls[1]}'
        f'server.port = {s.port}\nserver.bind = "127.0.0.1"\nserver.document-root = "{s.www}"\n'
        f"server.max-worker = {s.workers}\nserver.max-connections = 16384\nserver.max-fds = 40000\n"
        f'server.max-keep-alive-requests = 65535\nserver.errorlog = "{s.folder}/error.log"\n'
        f'$HTTP["url"] =~ "^/files/" {{ alias.url = ("/files/" => "{s.www}/") }}\n'
        f'else {{ proxy.server = ("" => (("host" => "127.0.0.1", "port" => {s.application}))) }}\n'
    )
    return [*command, "-D", "-f", f"{s.folder}/lighttpd.conf"]


def litespeed(command, s):
    """OpenLiteSpeed reads its settings from its own folder, so the image gets a copy of them in memory."""
    conf = IMAGES / "openlitespeed/usr/local/lsws/conf"
    guard = f"module mod_security {{\n modsecurity on\n modsecurity_rules_file {s.rules}\n ls_enabled 1\n}}\n" if s.rules else ""
    secure = "secure 0"
    if s.tls:
        secure = f"secure 1\n keyFile {s.tls.key}\n certFile {s.tls.cert}\n enableSpdy 15\n enableQuic {int(s.quic)}"
    if s.cache:
        (s.folder / "cache").mkdir(mode=0o777)
        (s.folder / "cache").chmod(0o777)
        guard += (
            f"module cache {{\n ls_enabled 1\n enableCache 1\n checkPublicCache 1\n checkPrivateCache 0\n qsCache 1\n reqCookieCache 1\n"
            f" respCookieCache 1\n expireInSeconds 3600\n ignoreReqCacheCtrl 1\n maxCacheObjSize 10000000\n maxStaleAge 200\n ignoreRespCacheCtrl 0\n storagePath {s.folder}/cache\n}}\n"
        )
    (conf / "httpd_config.conf").write_text(
        "serverName bench\nuser nobody\ngroup nogroup\npriority 0\n"
        # It takes at most 16, and with a larger number it falls back to 8.
        f"httpdWorkers {min(16, s.workers)}\nenableChroot 0\ninMemBufSize 60M\nswappingDir /tmp/swap\nmime conf/mime.properties\n"
        f"errorlog {s.folder}/error.log {{\n logLevel ERROR\n debugLevel 0\n rollingSize 10M\n}}\n"
        f"tuning {{\n quicEnable {int(s.quic)}\n maxConnections 16384\n connTimeout 300\n maxKeepAliveReq 32767\n keepAliveTimeout 60\n"
        " maxCachedFileSize 16384\n totalInMemCacheSize 64M\n maxMMapFileSize 1M\n totalMMapCacheSize 64M\n useSendfile 1\n"
        " enableGzipCompress 0\n enableBrCompress 0\n}\n"
        f"extprocessor application {{\n type proxy\n address http://127.0.0.1:{s.application}\n maxConns {min(10000, max(256, s.connections))}\n pcKeepAliveTimeout 60\n"
        " initTimeout 60\n retryTimeout 0\n respBuffer 0\n}\n"
        f"virtualhost bench {{\n vhRoot {s.folder}/\n configFile {s.folder}/vhost.conf\n allowSymbolLink 1\n enableScript 0\n restrained 0\n}}\n"
        f"listener web {{\n address 127.0.0.1:{s.port}\n reusePort 1\n {secure}\n map bench *\n}}\n{guard}"
    )
    # What has the name of a file below its docRoot never gets into its cache, so the files are elsewhere.
    (s.folder / "vhost.conf").write_text(
        f"docRoot {s.folder}/\ncontext /files/ {{\n type static\n location {s.www}/\n allowBrowse 1\n}}\n"
        "context / {\n type proxy\n handler application\n addDefaultCharset off\n}\n"
    )
    return [*command, "-n"]


def pingora(command, s):
    (s.folder / "pingora.yaml").write_text(f"version: 1\nthreads: {s.workers}\nupstream_keepalive_pool_size: {kept(s)}\n")
    where = [f"LISTEN=127.0.0.1:{s.port}", f"APPLICATION=127.0.0.1:{s.application}"]
    where += [f"CERTIFICATE={s.tls.cert}", f"KEY={s.tls.key}"] if s.tls else []
    return ["env", *where, *command, "-c", f"{s.folder}/pingora.yaml"]


def zentinel(command, s):
    """Zentinel is built on Pingora. Its firewall is a separate program that it asks about every request, as its makers show it.

    It leaves a quarter of 16 cores idle and more than half of 32. Neither more connections to that program (4 to 64) nor more calls at the
    same time (100 to 1,024) changes that, so both stay as they are.
    """
    command = ["chroot", "--userspec=65534:65534", *command[1:]]
    agent = asks = ""
    if s.rules:
        agent = (
            f'agents {{\n agent "rules" type="waf" {{\n  grpc "http://127.0.0.1:{s.port + 1000}"\n  events "request_headers"\n  timeout-ms 5000\n }}\n}}\n'
            'filters {\n filter "rules" {\n  type "agent"\n  agent "rules"\n  failure-mode "closed"\n }\n}\n'
        )
        asks = '  filters "rules"\n'
    protocol = 'protocol "http"\n'
    if s.tls:
        protocol = f'protocol "https"\n  tls {{\n   cert-file "{s.tls.cert}"\n   key-file "{s.tls.key}"\n  }}\n'
    (s.folder / "zentinel.kdl").write_text(
        f"system {{\n worker-threads {s.workers}\n}}\n"
        f'listeners {{\n listener "web" {{\n  address "127.0.0.1:{s.port}"\n  {protocol} }}\n}}\n{agent}'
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

#: The servers that speak HTTP/3 in the programs we use.
QUIC = {"Angie", "nginx", "OpenResty", "H2O", "HAProxy", "Envoy", "Caddy", "Traefik", "OpenLiteSpeed"}
#: The servers that keep answers in a cache without a program or a module from somebody else.
CACHES = {"Angie", "nginx", "OpenResty", "HAProxy", "Apache", "OpenLiteSpeed", "Varnish"}

#: The servers that can check requests with the OWASP rules: (image or program, path in the image, how it is set up, its firewall,
#: the settings in IMAGES/rules it starts from, its module). We know of none for H2O and lighttpd. Varnish
#: has an old one that we have not tested. Pingora is a library, and Zentinel is built on it.
FIREWALLS = {
    "Angie": ("angie", "/usr/sbin/angie", nginx_family, "ModSecurity 3", "modsecurity", "/usr/lib/angie/modules/ngx_http_modsecurity_module.so"),
    "nginx": ("nginx-crs", "/usr/sbin/nginx", nginx_family, "ModSecurity 3", "modsecurity", "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so"),
    "OpenResty": ("openresty-crs", "/usr/local/openresty/nginx/sbin/nginx", nginx_family, "ModSecurity 3", "modsecurity", "/modsecurity.so"),
    "OpenLiteSpeed": ("openlitespeed", "/usr/local/lsws/bin/openlitespeed", litespeed, "ModSecurity 3", "modsecurity", ""),
    "Apache": ("httpd-crs", "/usr/local/apache2/bin/httpd", apache, "ModSecurity 2", "modsecurity", ""),
    "HAProxy": ("haproxy", "/usr/local/sbin/haproxy", haproxy, "Coraza, a separate program", "coraza", ""),
    "Envoy": ("envoy-contrib", "/usr/local/bin/envoy", envoy, "Coraza", "coraza", ""),
    "Zentinel": ("zentinel", "/usr/local/bin/zentinel", zentinel, "ZentinelSec, a separate program", "modsecurity", ""),
    "Caddy": ("caddy-coraza", "/usr/bin/caddy", caddy, "Coraza", "coraza", ""),
    "Traefik": ("traefik", "/usr/local/bin/traefik", traefik, "Coraza, as WebAssembly", "coraza-old", ""),
}
#: Its firewall needs about 300 MB for every request that runs at the same time, so it gets four connections for each core. It makes
#: them when they are needed first and drops them when it is idle, so it gets some seconds of each load before that is measured. With 2 cores
#: it is at its full rate after 2 seconds, with 16 after 12.
FEWER, WARM = "Traefik", 4 + int(os.getenv("BENCH_CORES", "2"))
#: The firewall of Traefik needs about 300 MB for every request that runs at the same time.
GUARDED_LIMITS = {FEWER: 64}
