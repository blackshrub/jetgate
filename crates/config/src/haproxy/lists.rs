//! What there is to say about the lines of HAProxy that have no word of ours.

pub const PROGRAM: &str = "These lines are about the program of HAProxy itself";
pub const CONNECTIONS: &str = "jetgate looks after its connections without these lines";
pub const TLS: &str = "TLS is safe here without these lines";
pub const PROTOCOLS: &str = "HTTP/1.1, HTTP/2 and HTTP/3 are on without these lines";
pub const LOG: &str = "The lines of the log have a form of their own here, without these lines";
pub const FAILURES: &str = "When a server fails, the next one gets the request at once, without these lines";
pub const NUMBERS: &str = "\"jetgate apps\" and the metrics say how the servers are, in place of these lines";
pub const STATS: &str = "The address of the statistics page answers 404 here. \"jetgate apps\" and the metrics say how the servers are";
pub const ERRORS: &str = "jetgate has error pages of its own, in place of these lines";
pub const CHECKS: &str = "All servers of a group are checked in the same way, whatever these say";

/// The word before the name or nothing, the names, and what has to be known about them.
type List = &'static [(&'static str, &'static str, &'static str)];

/// Lines that the sites and groups are made of.
pub const DONE: &[(&str, &str)] = &[
    ("", " mode enabled disabled bind acl use_backend default_backend server default-server balance cookie retry-on log source "),
    ("option", " httpchk forwardfor "),
    ("timeout", " client server connect http-request http-keep-alive queue check tunnel "),
    ("http-response", " add-header del-header set-header "),
    ("http-after-response", " add-header del-header set-header "),
    ("http-check", " send expect "),
];

/// Lines that change nothing for visitors.
pub const NOTES: List = &[
    (
        "option",
        " abortonclose clitcpka contstats disable-h2-upgrade forceclose http-buffer-request http-ignore-probes http-keep-alive \
         http-no-delay http-pretend-keepalive http-server-close http-tunnel http-use-htx httpclose idle-close-on-response \
         independent-streams nolinger persist prefer-last-server socket-stats splice-auto splice-request splice-response srvtcpka \
         tcp-smart-accept tcp-smart-connect tcpka ",
        CONNECTIONS,
    ),
    ("timeout", " client-fin server-fin tarpit ", CONNECTIONS),
    ("", " backlog fullconn http-reuse max-keep-alive-queue max-session-srv-conns maxconn rate-limit ", CONNECTIONS),
    ("option", " dontlog-normal dontlognull httplog httpslog log-health-checks log-separate-errors logasap tcplog ", LOG),
    ("", " capture declare error-log-format log-format log-format-sd log-steps log-tag ", LOG),
    ("option", " allbackups redispatch ", FAILURES),
    ("", " retries ", FAILURES),
    ("http-check", " comment send-state ", PROGRAM),
    ("", " bind-process description email-alert guid hash-balance-factor hash-type id load-server-state-from-file ", PROGRAM),
    ("", " compression ", "Answers are compressed without these lines"),
    ("", " stats ", STATS),
];

/// Whole parts that change nothing for visitors.
pub const PARTS: List = &[
    ("", " resolvers ", "Names of servers are looked up in the way of this machine, without these parts"),
    ("", " log-profile ring traces ", LOG),
    ("", " mailers peers ", PROGRAM),
    ("", " cache http-errors ", "These parts count only where another line names them"),
    ("", " acme ", "jetgate gets certificates by itself, without these parts"),
];

pub const LINES: &str = "jetgate has lines of its own for this in its language: redirect, respond, deny, rewrite, header and app-header.";
const CHECK: &str = "Name a page of the application that says how it is: option httpchk GET /health";

/// Lines that HAProxy has given up.
pub const GONE: &str = " reqadd reqallow reqdel reqdeny reqiallow reqidel reqideny reqipass reqirep reqisetbe reqitarpit reqpass \
                        reqrep reqsetbe reqtarpit rspadd rspdel rspdeny rspidel rspideny rspirep rsprep ";
pub const NEWER: &str =
    "Write the line that took its place, such as http-request set-header, http-request deny or http-response set-header.";

/// Checks that speak the language of a server. With `mode tcp` they are read as one that opens a connection.
pub const PORT_CHECKS: &str = " ldap-check mysql-check pgsql-check redis-check smtpchk ssl-hello-chk tcp-check ";

/// Lines and parts that are a problem, and what can be done about them.
pub const LATER: List = &[
    ("", " use-server ", "Write a backend with only this server, and a line \"use_backend\" that leads to it."),
    ("http-response", " deny ", "Let the application keep this answer back, or refuse the request itself: http-request deny"),
    ("http-response", " replace-header replace-value ", "Write the whole value: http-response set-header X-Frame-Options DENY"),
    ("http-response", " set-status ", "Let the application send this status."),
    ("http-after-response", " replace-header replace-value ", "Write the whole value: http-after-response set-header X-Frame-Options DENY"),
    ("http-after-response", " set-status ", "Let the application send this status."),
    (
        "",
        " tcp-request ",
        "Write a line with the same condition into each frontend that leads here. \"tcp-request connection reject\" can ask for src.",
    ),
    ("", " tcp-response ", LINES),
    (
        "",
        " stick-table ",
        "To limit how often a visitor asks, write: stick-table type ip size 100k expire 30s store http_req_rate(10s). To keep a visitor with the same server, write \"balance source\".",
    ),
    ("", " stick ", "To keep a visitor with the same server, write \"balance source\" in its place."),
    ("option", " external-check ", CHECK),
    ("option", PORT_CHECKS, CHECK),
    ("http-check", " connect disable-on-404 set-var unset-var ", CHECK),
    ("", " external-check tcp-check ", CHECK),
    ("", " program ", "Start this program as a service of its own, and write \"# jetgate: skip\" above this part."),
];
