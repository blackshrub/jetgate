//! What there is to say about the lines of HAProxy that have no word of ours.

pub const PROGRAM: &str = "These lines are about the program of HAProxy itself";
pub const CONNECTIONS: &str = "jetgate looks after its connections without these lines";
pub const TLS: &str = "TLS is safe here without these lines";
pub const PROTOCOLS: &str = "HTTP/1.1, HTTP/2 and HTTP/3 are on without these lines";
pub const LOG: &str = "The lines of the log have a form of their own here, without these lines";
pub const FAILURES: &str = "When a server fails, the next one gets the request at once, without these lines";
pub const NUMBERS: &str = "\"jetgate apps\" and the metrics say how the servers are, in place of these lines";
pub const ERRORS: &str = "jetgate has error pages of its own, in place of these lines";
pub const CHECKS: &str = "All servers of a group are checked in the same way, whatever these say";

/// The word before the name or nothing, the names, and what has to be known about them.
type List = &'static [(&'static str, &'static str, &'static str)];

/// Lines that the sites and groups are made of.
pub const DONE: &[(&str, &str)] = &[
    ("", " mode bind default_backend server default-server balance cookie retry-on log "),
    ("option", " httpchk forwardfor "),
    ("timeout", " client server connect http-request http-keep-alive queue check "),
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
    ("", " bind-process description email-alert enabled guid hash-balance-factor hash-type id load-server-state-from-file ", PROGRAM),
    ("", " compression ", "Answers are compressed without these lines"),
    ("", " disabled ", "These parts are out of use in HAProxy, and here too"),
    ("", " stats ", NUMBERS),
];

/// Whole parts that change nothing for visitors.
pub const PARTS: List = &[
    ("", " resolvers ", "Names of servers are looked up in the way of this machine, without these parts"),
    ("", " log-profile ring traces ", LOG),
    ("", " mailers peers ", PROGRAM),
    ("", " cache http-errors ", "These parts count only where another line names them"),
    ("", " acme ", "jetgate gets certificates by itself, without these parts"),
];

const LINES: &str = "jetgate has lines of its own for this in its language: redirect, respond, deny, header and app-header.";
const TUNNEL: &str = "Let the application send something on its WebSocket connections more often than \"timeout server\" says. Then \
                      write \"# jetgate: skip\" above the line.";
const CHECK: &str = "Name a page of the application that says how it is: option httpchk GET /health";

/// Lines and parts that are a problem, and what can be done about them.
pub const LATER: List = &[
    ("", " acl use-server use_backend ", "In the language of jetgate each name is a site of its own: shop.example.com { app shop }"),
    ("", " http-after-response http-request http-response monitor-uri redirect tcp-request tcp-response ", LINES),
    ("", " stick stick-table ", "To keep a visitor with the same server, write \"balance source\" in its place."),
    ("timeout", " tunnel ", TUNNEL),
    ("option", " external-check ldap-check mysql-check pgsql-check redis-check smtpchk ssl-hello-chk tcp-check ", CHECK),
    ("http-check", " connect disable-on-404 set-var unset-var ", CHECK),
    ("", " external-check tcp-check ", CHECK),
    ("", " program ", "Start this program as a service of its own, and write \"# jetgate: skip\" above this part."),
];
