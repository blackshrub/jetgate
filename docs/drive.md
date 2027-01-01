# Shared Drive

Use Shared Drive to mount a folder on your server as a network drive on Windows, macOS or Linux. People can open, save, rename and
delete files just as they would on a local disk. Shared Drive uses WebDAV (RFC 4918) and requires no extra software on the server or
client.

```jetgate
files.example.com {
  files /var/www/share
  login /etc/jetgate/users
  webdav on
}
```

Set `files` to the folder you want to share and `login` to the file with [usernames and passwords](access.md#names-and-passwords). Add
`webdav on` to share the folder as a drive. jetgate [obtains the certificate automatically](certificates.md).

## Preparation

The user account that runs jetgate must own the folder. Run these commands to create the folder and the first login.

```sh
sudo install -d -o jetgate -g jetgate /var/www/share
sudo htpasswd -B -c /etc/jetgate/users alice
```

The packaged service cannot write to `/usr`, `/boot` and `/etc`, so choose a folder outside those directories.

## Opening the drive

| Program | Steps |
| --- | --- |
| Explorer (Windows) | "This PC", "Map network drive", then `https://files.example.com/` as the folder |
| Finder (macOS) | "Go", "Connect to Server", then `https://files.example.com/` |
| Files (GNOME) | `davs://files.example.com/` in the address bar |
| Dolphin (KDE) | `webdavs://files.example.com/` in the address bar |
| rclone | `rclone config create share webdav url=https://files.example.com/ user=alice pass=PASSWORD`, then `rclone copy photos share:photos` |

Office applications open documents directly from the drive. While someone edits a document, the application locks it. Other people can
still read it.

Windows accepts files of up to 50 MB from such a drive. `FileSizeLimitInBytes` raises this limit to 4 GB at most. The value is in the
registry under `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient\Parameters`. If Windows does not find the drive, its service
"WebClient" has to be started.

## A folder for each person

Use `{user}` in the path to give each person access only to the folder that matches their username.

```jetgate
files.example.com {
  files /var/www/users/{user}
  login /etc/jetgate/users
  webdav on
}
```

Create each folder before the first login, for example `/var/www/users/alice`. Visitors without a username, including those admitted
by IP address alone, cannot access any folder.

## Reading for all, changes for some

`except GET` contains rules for all methods other than GET. In this example everybody can read the files, and only the office network can
change them:

```jetgate
files.example.com {
  files /var/www/share
  except GET { allow 10.0.0.0/8 }
  webdav on
}
```

To make the drive read-only for everyone who has access, replace `webdav on` with `webdav PROPFIND`.

## Folders that nobody can delete

`keep 1` prevents users from deleting, renaming or moving any item at the root of the drive. `keep 2` also protects the next level
down.

```jetgate
files.example.com {
  files /var/www/share
  login /etc/jetgate/users
  webdav on keep 1
}
```

If `/var/www/share` has a folder for each department, the department folders stay in place and users can still change their contents.

## Security properties

- **No access without a check:** `jetgate check` refuses a drive that is open to everybody. A drive needs `login`, `token`, `ask`, `allow`
  or `except GET`.
- **No programs:** files in a drive are never executed. A folder in which PHP runs cannot be a drive.
- **Interrupted uploads.** The new file replaces the old one only after jetgate has written the entire upload to disk. After an interrupted upload the
  old file is still there.
- **No lost work:** a locked file can only be changed by the person who holds the lock. Locks last up to one hour, and programs renew them.
  They stay valid during an upgrade and a restart of jetgate.
- **Protected names:** files that begin with `.ht` are neither shown nor changed. The same applies to names that
  begin with `.jetgate-`, which are uploads in progress. The file with the logins cannot be inside the drive.
- **Other blocks:** a path under the drive with its own block and different access rules is inaccessible through the drive. This includes
  the folder itself when a program leaves out the slash at the end. If such a block is a drive too, nobody can lock a folder that contains it.
- **Conditions about the path:** see the next section.
- **Symbolic links:** the [`links`](access.md#symbolic-links) line applies. Deleting or moving a link never affects its target.
- **Firewall:** addresses and headers are inspected. The content of the files is not, because a document may contain anything.
- **Space:** 1 GB of the disk remains free, or a tenth of a smaller disk. An upload that does not fit is refused with status 507.

If you use [`ask`](access.md#external-authentication) for access control, the external service must also check the `Destination`
header. It specifies where to copy or move the file.

### Closing one folder in a drive

Give the folder a block of its own. The rules of the block then apply to every program:

```jetgate
files.example.com {
  files /var/www/share
  login /etc/jetgate/users
  webdav on

  /private/* {
    login /etc/jetgate/users for alice
  }
}
```

A condition is the weaker choice. A program that uses a drive sends one request for a whole folder, and the condition can only judge the one
path that the request contains. `jetgate check` therefore refuses `if {path} ~ ^/private/ { deny all }` in a drive. If a condition
judges the path indirectly, for example through a [`map`](configuration.md#values) or a name from `set`, jetgate also evaluates it for the target of a
copy or move. Whole folders can then not be copied, moved, deleted or locked, and `jetgate check` names the line.

## Limits

- `upload 2GB` limits the size of one file. Without this line there is no limit.
- One request copies, moves or deletes at most 50,000 files, in folders of up to 100 levels.
- A folder with more than 50,000 files cannot be listed. The program receives status 507, and the log advises to divide the files among several
  folders.
- There is room for 10,000 locks, and for 1,000 of each person.
- If the disk does not respond, a program waits for at most 60 seconds. Copies and other long jobs may take longer.
- A path that a line `rewrite` has changed can be read and written, but not moved or copied.
- Programs can store up to 60,000 bytes of properties with a file or folder. Some file systems have less room: ext4 usually allows about 4,000
  bytes. If the room is not enough, the program receives status 507 and the earlier properties stay.
- Locks apply on one server. In a [cluster](cluster.md), one server should serve the drive. A power failure ends them.
  They remain after a restart or an upgrade of jetgate.
- Applications save the data they receive. Keep directives that modify files in transit, such as `includes`, `replace` and
  `charset … from`, out of the drive block.
- There are no quotas, no older versions of a file, no access rules for single files, and no calendars or contacts.

## Compatibility

A file's `getcontenttype` property includes the same character set as a download. For example, with `charset utf-8`, a plain text
file reports `text/plain; charset=utf-8`. A character set in the file type itself takes precedence unless
[conversion or an explicit override](headers.md) changes it.

A file can have a modification date before 1970. An upload with `X-OC-Mtime: -86400` sets the date to 31 December 1969 at
midnight GMT. For a fraction, jetgate keeps the second the time falls in. For example, `X-OC-Mtime: -0.5` sets the date to
23:59:59 GMT that day. Conditional requests compare the full date, including for these older files. When jetgate converts the text for a
download, the response omits `Last-Modified` and `ETag`. `getlastmodified` still gives the date of the file on disk.

When a program sets a property with `PROPPATCH`, jetgate keeps its language even if `xml:lang` appears on a parent element.
The program may include `xmlns:xml="http://www.w3.org/XML/1998/namespace"` or leave it out.

With the firewall enabled, jetgate passes all 104 tests in the public litmus suite. Tests also cover rclone and cadaver. Automated
tests reproduce requests from Explorer, Finder and Microsoft Office. The three applications themselves remain untested.

## Directive reference

| Line | Description |
| --- | --- |
| `webdav on` | Opens the folder as a drive, with all methods. |
| `webdav PUT DELETE MKCOL` | Only these methods. The others are `PROPFIND`, `PROPPATCH`, `COPY`, `MOVE`, `LOCK` and `UNLOCK`. |
| `webdav on mode 660` | The rights of new files. Whoever can read a file can also open a new folder. The usual rights are those of the system, mostly 644. |
| `webdav on parents` | Missing folders on the way to a new file are created. |
| `webdav on keep 1` | The upper level cannot be deleted or moved. |
| `webdav off` | Closes the drive in a block below. |

## Migrating from nginx

`dav_methods`, `dav_ext_methods`, `dav_access`, `create_full_put_path` and `min_delete_depth` are read unchanged. The lines `dav_ext_lock`
and `dav_ext_lock_zone` are not needed, because locks have a place of their own.

## Migrating from Apache

`Dav On` is read together with the access rules of the same folder. `DavLockDB` and `DavMinTimeout` are not needed. The properties that
programs store with a file are kept as extended attributes of the file. Those in the `.DAV` folders of Apache are not transferred.
