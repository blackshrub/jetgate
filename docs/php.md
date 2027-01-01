# PHP and FastCGI

jetgate runs PHP applications through PHP-FPM and serves static files directly. Two lines configure WordPress, Laravel, Drupal
and nearly every other PHP application.

```jetgate
example.com {
  files /var/www/example/public
  php /run/php/php-fpm.sock
}
```

jetgate sends scripts to PHP-FPM. If a request matches neither a file nor a script, jetgate forwards it to `index.php` with the original
query string. The front controllers in these applications expect this, so you can omit the `try` line. For a directory request,
jetgate serves `index.php` or `index.html`, or the files you specify with `index` in the same block.

PHP applications get the same features as other applications. The firewall inspects each request before it reaches a script.
jetgate [compresses](compression.md) responses and can [cache them](cache.md). Clients can connect over HTTP/2 and HTTP/3.

## Handled without configuration

- **Uploaded files:** a path such as `/uploads/cat.jpg/x.php` does not run the uploaded file `cat.jpg` as a script. A script must exist
  under its own name. Otherwise jetgate responds with status 404, and PHP does not receive the request.
- **Scripts in upload folders:** a script below a folder named `uploads` or `upload` does not run, and neither does one in
  `sites/default/files` of Drupal. [One line](access.md#files-that-stay-closed) permits it.
- **Rules of a path:** a login, an address rule or a limit of a path also applies to its scripts, for example
  `/admin/* login /etc/jetgate/users` or `/wp-login.php limit 5/m per client`. It still applies if something follows the name of the
  script, as in `/wp-login.php/x`.
- **New releases:** a release takes effect immediately. If the folder is a symbolic link, as with Deployer and Capistrano, jetgate passes
  the target directory to PHP. OPcache sees a new path for each release, so you can leave PHP-FPM running.
- **Log entries:** if PHP has no `error_log` of its own, jetgate logs the request followed by the PHP message. If the request gets
  no response, the log explains why.
  Up to 64 KB of messages are kept for each request.

  ```text
  php: GET example.com/shop/7: PHP Warning:  Undefined variable $price in /var/www/example/public/shop.php on line 12
  unix:/run/php/php-fpm.sock: there is no such socket. Start the application, or correct the path (GET example.com/)
  ```

- **`httpoxy`:** the `Proxy` header of a client is never passed to a script as `HTTP_PROXY`.

A path that only holds settings, such as `/media/* expires 1h`, runs scripts as the site does. This block keeps them off:

```jetgate
example.com {
  files /var/www/example/public
  php /run/php/php-fpm.sock

  /media/* {
    expires 1h
    *.php deny all
  }
}
```

## Access to the socket of PHP-FPM

The server runs as the user `jetgate`, and PHP-FPM decides which users may open its socket. On Debian and Ubuntu, the package of jetgate
[arranges this](running.md#user-and-permissions). On Red Hat Enterprise Linux and Fedora, `/etc/php-fpm.d/www.conf` lists the
users. Add `jetgate` to this line:

```ini
listen.acl_users = apache,nginx,jetgate
```

Then type `systemctl restart php-fpm`. If root runs `jetgate check`, it opens the socket of each application as the user `jetgate`. It
reports a socket that is missing, that no application answers, or that this user may not open, and how to correct it.

## PHP in a container

In a container, the scripts have a different path than on the host. `root` states the path inside the container:

```jetgate
example.com {
  files /var/www/shop/public
  php 127.0.0.1:9000 {
    root /var/www/html/public
  }
}
```

Without this line, PHP reports "File not found." or "Primary script unknown".

## Several PHP servers

jetgate distributes the requests across all listed addresses. A server that fails is not used for some time, and the other servers process
its requests:

```jetgate
example.com {
  files /var/www/example
  php 10.0.0.5:9000, 10.0.0.6:9000
}
```

Two applications on the same site each have a block of their own. The path of the block, here `/old/`, is also part of the path to the
files, as it is part of the address:

```jetgate
example.com {
  files /var/www/main
  php /run/php/php8.4-fpm.sock

  ~ ^/old/.+\.php$ {
    php /run/php/php7.4-fpm.sock
  }
}
```

## Caching

WordPress normally generates a page for each visitor. Use `cache` to store the response so PHP can skip that work on later requests.
Visitors still receive personalized pages if they are signed in, have posted a comment, have opened a protected page or have items
in their shopping cart.

```jetgate
example.com {
  files /var/www/example
  php /run/php/php-fpm.sock
  cache 10m
  cache-private {cookie.wordpress_logged_in_*} {cookie.comment_author_*} {cookie.wp-postpass_*} {cookie.woocommerce_items_in_cart}
}
```

A response that sets a cookie or is marked `private` is not stored. Other applications require the names of their own cookies. For details,
see [Response cache](cache.md).

## Processes, timeouts and uploads

- **Processes:** a PHP process is occupied only while its script runs. The script starts when the upload is complete, and [a slow
  client](applications.md#slow-clients) does not occupy the process afterwards. For downloads of more than 1 MB, set how much data may be
  buffered: `buffer answers 1GB`.
- **Persistent connections:** with `keep`, a PHP-FPM process remains assigned to its connection even when there are no requests. jetgate
  gives up such a connection as soon as another request is waiting, so that no client waits for an idle process. Each request on the
  connection has a number of its own, and jetgate ignores what a script sends late for an earlier one.
- **Slow scripts:** set `timeout answer 5m`, and raise `max_execution_time` in PHP as well.
- **All processes busy:** if PHP-FPM refuses a request because it is full, the client receives status 503, and the log says that the application
  has no room for another request. Raise `pm.max_children` in this case.
- **Large uploads:** set `upload 100MB`, and raise `post_max_size` and `upload_max_filesize` in PHP as well.

## Values for scripts

Scripts receive the following values in `$_SERVER`: `SCRIPT_FILENAME`, `SCRIPT_NAME`, `PATH_INFO`, `DOCUMENT_ROOT`, `REQUEST_URI`,
`QUERY_STRING`, `REQUEST_METHOD`, `REQUEST_SCHEME`, `HTTPS`, `CONTENT_TYPE`, `CONTENT_LENGTH`, `REMOTE_ADDR`, `REMOTE_PORT`, `REMOTE_USER`,
`SERVER_NAME`, `SERVER_ADDR`, `SERVER_PORT` and `SERVER_PROTOCOL`, and each request header as `HTTP_*`. If another server is located in
front of jetgate, `REMOTE_ADDR` still contains the address of the client, provided that [`trust`](behind.md) names that server.

If a client sends a header several times, the script receives one value with the parts joined by commas, and for cookies by semicolons.

An explicit `param` takes precedence over a request header and over `app-header` in FastCGI, uwsgi and SCGI. For example,
with `app-header X-Color blue` and `param HTTP_X_COLOR green`, the script gets one `HTTP_X_COLOR` with the value `green`.
If the parameter has `if-not-empty` and its value is empty, the script gets no variable of that name.

## Other FastCGI applications

Use `fastcgi` for applications other than PHP that support FastCGI. jetgate skips directory and script checks and sends the request
parameters to the application along with any values you set with `param`.

If the response contains `Location` and no `Status`, the client receives the status 302. Any other response without `Status` has the status 200.

```jetgate
example.com {
  /tool/* fastcgi 127.0.0.1:9100 {
    param SCRIPT_FILENAME /opt/tool/run
    keep
  }
}
```

## Python, Ruby and Perl behind uWSGI or SCGI

Use `uwsgi` or `scgi` to connect to applications that support the corresponding protocol. uWSGI runs Django, Flask and other Python applications.

```jetgate
example.com {
  /static/* { files /var/www/shop/static; expires 30d }
  uwsgi unix:/run/shop.sock
}
```

- **Start of uWSGI:** `uwsgi --socket /run/shop.sock --chmod-socket=660 --wsgi-file shop/wsgi.py`. The user of jetgate needs access to the
  socket.
- **Values:** the application receives the path as `PATH_INFO`, an empty `SCRIPT_NAME`, and the values that every script receives. `param`
  adds others.
- **Below a path:** `split` separates the path of the application from the rest. Django then writes its links with `/shop`:

  ```jetgate
  example.com {
    /shop/* uwsgi 127.0.0.1:3031 { split "^(/shop)(/.*)$" }
  }
  ```

- **Long requests:** uWSGI accepts 4 KB of values for one request. If it reports `invalid request block size`, start it with
  `--buffer-size 32768`.
  A single value of more than 65,535 bytes does not fit into the protocol, and the client receives status 431.
- **Uploads:** both protocols state the length of an upload first. If a client sends one without its length, jetgate receives all of it
  before the application gets the request.

## Directive reference

| Line | Description |
| --- | --- |
| `php /run/php/php-fpm.sock` | The address of PHP-FPM: a Unix socket, or an IP address with a port. Several addresses are separated by commas. |
| `php 127.0.0.1:9000 { root /var/www/html }` | The folder as PHP-FPM sees it, if its path differs. |
| `php 127.0.0.1:9000 { index start.php }` | The script for a folder, if it is not `index.php`. |
| `php 127.0.0.1:9000 { param APP_ENV production }` | An additional value for every script. With `if-not-empty` at the end, an empty value is omitted. |
| `php 127.0.0.1:9000 { split "^(.+\.php5)(/.*)$" }` | The pattern that separates the script in a path from its `PATH_INFO`. |
| `php 127.0.0.1:9000 { keep }` | Keeps the connection open for the next request. |
| `fastcgi 127.0.0.1:9100` | The address of another FastCGI application. `param` and `keep` apply here as well. |
| `uwsgi 127.0.0.1:3031` | The address of an application that speaks the uwsgi protocol. `param`, `split`, `index` and `root` apply here as well. |
| `uwsgi 127.0.0.1:3031 { modifier 5 }` | The plugin of uWSGI that runs the application, for example 5 for Perl. A second number is possible. |
| `scgi 127.0.0.1:4000` | The address of an application that speaks SCGI. `param`, `split`, `index` and `root` apply here as well. |

## Migrating from nginx

jetgate reads `fastcgi_pass`, `fastcgi_param`, `fastcgi_split_path_info`, `fastcgi_index`, `fastcgi_keep_conn`, `fastcgi_cache` and the
related directives unchanged, including those in `snippets/fastcgi-php.conf`, and the same directives for `uwsgi` and `scgi`.
`jetgate check /etc/nginx` shows how it interprets them.
Scripts receive all values of `$_SERVER` that nginx and Apache set. Two differences apply:

- **Uploaded files:** nginx requires an additional directive so that a path such as `/uploads/cat.jpg/x.php` does not reach PHP, and many
  published configurations omit it. jetgate requires none.
- **Persistent connections:** in nginx, the number of connections must be calculated, or clients wait for idle processes. In jetgate, this
  is not necessary.
