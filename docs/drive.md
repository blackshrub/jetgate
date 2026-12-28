# Shared Drive

Shared Drive opens a folder of the server as a network drive on Windows, macOS and Linux. People open, save, rename and delete files there
as on their own disk, without additional software on either side. The protocol behind it is WebDAV (RFC 4918).

```jetgate
files.example.com {
  files /var/www/share
  login /etc/jetgate/users
  webdav on
}
```

`files` names the folder, `login` the file with the [names and passwords](access.md#names-and-passwords), and `webdav on` opens the folder
as a drive. The certificate for the address is [obtained automatically](certificates.md).

## Preparation

The folder has to belong to the user that jetgate runs as. These two commands create the folder and the first login:

```sh
sudo install -d -o jetgate -g jetgate /var/www/share
sudo htpasswd -B -c /etc/jetgate/users alice
```

The packaged service cannot write to `/usr`, `/boot` and `/etc`, so the folder has to be in another place.

## Opening the drive

| Program | Steps |
| --- | --- |
| Explorer (Windows) | "This PC", "Map network drive", then `https://files.example.com/` as the folder |
| Finder (macOS) | "Go", "Connect to Server", then `https://files.example.com/` |
| Files (GNOME) | `davs://files.example.com/` in the address bar |
| Dolphin (KDE) | `webdavs://files.example.com/` in the address bar |
| rclone | `rclone config create share webdav url=https://files.example.com/ user=alice pass=PASSWORD`, then `rclone copy photos share:photos` |

Office programs open a document directly from the drive and lock it while somebody works on it. Everybody else can read it in the meantime.

Windows accepts files of up to 50 MB from such a drive. `FileSizeLimitInBytes` raises this limit to 4 GB at most. The value is in the
registry under `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient\Parameters`. If Windows does not find the drive, its service
"WebClient" has to be started.

## A folder for each person

`{user}` stands for the name of the login. Each person then sees a folder of their own and no other:

```jetgate
files.example.com {
  files /var/www/users/{user}
  login /etc/jetgate/users
  webdav on
}
```

The folder of a person has to exist before the first login, for example `/var/www/users/alice`. A visitor without a name, for example one who
is admitted by address, does not get to any folder.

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

With `webdav PROPFIND` instead of `webdav on`, the drive can only be read, by anybody who is admitted.

## Folders that nobody can delete

With `keep 1`, nothing that is directly in the drive can be deleted, renamed or moved. `keep 2` also covers the level below:

```jetgate
files.example.com {
  files /var/www/share
  login /etc/jetgate/users
  webdav on keep 1
}
```

If `/var/www/share` contains one folder for each department, these folders always stay, and everything in them can be changed.

## Security properties

- **No access without a check:** `jetgate check` refuses a drive that is open to everybody. A drive needs `login`, `token`, `ask`, `allow`
  or `except GET`.
- **No programs:** files in a drive are never executed. A folder in which PHP runs cannot be a drive.
- **No half files:** a new file replaces the old one only when it has arrived completely and is on the disk. After an interrupted upload the
  old file is still there.
- **No lost work:** a locked file can only be changed by the person who holds the lock. Locks last up to one hour, and programs renew them.
  They stay valid during an upgrade and a restart of jetgate.
- **Protected names:** files that begin with `.ht` are neither shown nor changed. The file with the logins cannot be inside the drive.
- **Other blocks:** if a path below the drive has a block of its own with other access rules, the drive does not reach into it.
- **Symbolic links:** the [`links`](access.md#symbolic-links) line applies. Deleting or moving a link never affects its target.
- **Firewall:** addresses and headers are inspected. The content of the files is not, because a document may contain anything.
- **Space:** 1 GB of the disk remains free, or a tenth of a smaller disk. An upload that does not fit is refused with status 507.

If [`ask`](access.md#external-authentication) decides about the access, the external service also has to judge the header `Destination`. It
contains the address that a file is copied or moved to.

## Limits

- `upload 2GB` limits the size of one file. Without this line there is no limit.
- One request copies, moves or deletes at most 50,000 files, in folders of up to 100 levels.
- Locks apply on one server. In a [cluster](cluster.md), one server should serve the drive. A power failure ends them.
- Programs save what they read, so the block of a drive should not contain lines that change files on the way, such as `includes`,
  `replace` and `charset … from`.
- There are no quotas, no older versions of a file, no access rules for single files, and no calendars or contacts.

## Compatibility

The public test suite litmus passes with all of its 104 tests, with the firewall switched on. rclone and cadaver have been tested as well.
The requests of Explorer, Finder and Microsoft Office are part of the automated tests of jetgate. These three programs themselves have not
been tested yet.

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
