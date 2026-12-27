# PHP

Two lines run WordPress, Laravel, Drupal and nearly every other PHP application:

```jetgate
example.com {
  files /var/www/example/public
  php /run/php/php-fpm.sock
}
```

jetgate sends the files of the folder itself, and gives every script to PHP-FPM. What is neither a file nor a script goes to `index.php`, with
its query. That is what the front controllers of those applications expect, so there is no line with `try` to copy from somewhere.

Everything that jetgate does for other applications holds for PHP too: the firewall reads each request before a script sees it, answers get
[smaller](compression.md) and can be [kept](cache.md), and visitors come over HTTP/2 and HTTP/3.

## What you do not have to look after

- **Uploaded files are not run as scripts.** A script has to exist under its own name. `/uploads/cat.jpg/x.php` is answered with 404, and PHP
  never hears of it. In nginx this takes a line that many copies on the web leave out.
- **A new release counts at once.** If the folder is a link, as Deployer and Capistrano set it, jetgate gives PHP the folder behind the
  link. OPcache then sees a new path for each release, and nobody has to restart PHP-FPM.
- **The log says which request it was.** As long as PHP has no `error_log` of its own, what a script complains about comes to the log of
  jetgate, with the request in front of it. A request without an answer says why:

  ```text
  php: GET example.com/shop/7: PHP Warning:  Undefined variable $price in /var/www/example/public/shop.php on line 12
  unix:/run/php/php-fpm.sock: there is no such socket. Start the application, or correct the path (GET example.com/)
  ```

- **`httpoxy` is closed.** The header `Proxy` of a visitor never becomes `HTTP_PROXY`.

## PHP in a container

There the scripts lie somewhere else than here. `root` says where:

```jetgate
example.com {
  files /var/www/shop/public
  php 127.0.0.1:9000 {
    root /var/www/html/public
  }
}
```

Without that line PHP answers "File not found." or "Primary script unknown".

## More than one PHP

Several addresses share the work. One that fails is left alone for a while, and the others answer for it:

```jetgate
example.com {
  files /var/www/example
  php 10.0.0.5:9000, 10.0.0.6:9000
}
```

Two applications in one site each get their own block. The path in front of it is part of the folder here, as it is for the visitor:

```jetgate
example.com {
  files /var/www/main
  php /run/php/php8.4-fpm.sock

  ~ ^/old/.+\.php$ {
    php /run/php/php7.4-fpm.sock
  }
}
```

## Pages from the cache

WordPress makes the same page again for each visitor. `cache` keeps it, and PHP rests:

```jetgate
example.com {
  files /var/www/example
  php /run/php/php-fpm.sock
  cache 10m
}
```

An answer that sets a cookie or says `private` is not kept. More about this is in [the page about the cache](cache.md).

## What the block can say

In the braces behind the address stands what is not as usual:

- **root**, as in `php 127.0.0.1:9000 { root /var/www/html }`: where PHP sees the folder, if that is another place.
- **index**, as in `php 127.0.0.1:9000 { index start.php }`: the script that stands for a folder, if it is not `index.php`.
- **param**, as in `php 127.0.0.1:9000 { param APP_ENV production }`: tells every script one thing more. With `if-not-empty` behind it, it
  is left out when there is nothing to say.
- **split**, as in `php 127.0.0.1:9000 { split "^(.+\.php5)(/.*)$" }`: where a script ends in a path, and its `PATH_INFO` begins.
- **keep**, as in `php 127.0.0.1:9000 { keep }`: leaves the connection open for the next request.

With `keep`, a process of PHP-FPM belongs to its connection even while nobody asks for anything. In nginx you have to count, or visitors wait
for processes that do nothing. In jetgate such a connection gives way as soon as another request waits.

Slow scripts need `timeout answer 5m`, and large uploads `upload 100MB`. Raise `max_execution_time`, `post_max_size` and
`upload_max_filesize` in PHP as well.

A process is only busy while its script runs. It starts when the whole upload is here, and [a slow visitor](applications.md#when-a-visitor-is-slow)
does not hold it up afterwards. For downloads of more than 1 MB, say how much may wait: `buffer answers 1GB`.

## What a script is told

All of `$_SERVER` that nginx and Apache set: `SCRIPT_FILENAME`, `SCRIPT_NAME`, `PATH_INFO`, `DOCUMENT_ROOT`, `REQUEST_URI`, `QUERY_STRING`,
`REQUEST_METHOD`, `REQUEST_SCHEME`, `HTTPS`, `CONTENT_TYPE`, `CONTENT_LENGTH`, `REMOTE_ADDR`, `REMOTE_PORT`, `REMOTE_USER`, `SERVER_NAME`,
`SERVER_ADDR`, `SERVER_PORT` and `SERVER_PROTOCOL`, and each header as `HTTP_*`. If another server stands in front, `REMOTE_ADDR` is the
visitor all the same, as soon as [`trust`](behind.md) names that server.

## Other applications that speak FastCGI

`fastcgi` knows nothing about folders and scripts. It tells the application what the request says, and what you add:

```jetgate
example.com {
  /tool/* fastcgi 127.0.0.1:9100 {
    param SCRIPT_FILENAME /opt/tool/run
    keep
  }
}
```

## Coming from nginx

Give jetgate the file as it is. It reads `fastcgi_pass`, `fastcgi_param`, `fastcgi_split_path_info`, `fastcgi_index`, `fastcgi_keep_conn`,
`fastcgi_cache` and the lines around them, also from `snippets/fastcgi-php.conf`. `jetgate check /etc/nginx` says how it understands them.
