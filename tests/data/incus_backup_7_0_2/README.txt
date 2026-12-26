Instance backups of Incus 7.0.2 (incus 7.0.2-4~bpo13+1), taken on the lab cluster on 26.12.2026.
The protocol fake (tests/_incus_fake_tar.py) writes and reads tarballs in this shape.

vm-index.yaml       backup/index.yaml of the VM vm1 (alpine 3.22, 10 GiB root, compression none;
                    the gzip one differs in its times only)
vm-list.txt         tar --numeric-owner -tvf of that backup, all 34 entries; the disk is the last
                    entry, backup/virtual-machine.img, 0/0 0600, 10737418240 bytes (not sparse)
ct-index.yaml       backup/index.yaml of the container web1 (debian 13, compression none)
ct-list.txt         part of tar --numeric-owner -tvf of that backup (15,743 entries in all, 15,720
                    of them 0/0): every entry outside backup/container/rootfs, the first rootfs
                    entries, the one hard link (its target is the full archive path) and the
                    entries with other ids. The rootfs holds the guest's own ids (0/42, 998/998),
                    only backup/container (1000000/0) and credentials (1000000/1000000) carry host ids
crafted-ct-index-accepted.yaml
                    an index written from scratch that Incus imported (with backup/container/ and
                    the rootfs entries of web1): no volatile keys, profiles [], the volume struct
crafted-ct-index-no-volume.yaml
                    the same without config.volume: the 202 came, then the operation failed
                    "Failed importing backup: No storage volume struct in the backup file found.
                    The storage volume needs to be recovered manually"
