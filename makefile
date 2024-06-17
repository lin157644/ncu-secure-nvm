CC = gcc
FILESYSTEM_FILES = efs.c enc.c
MOUNT_POINT = ./mnt
STORE_POINT = /home/xslin/fuse/store

efs: $(FILESYSTEM_FILES)
	$(CC) -Wall $(FILESYSTEM_FILES) -std=gnu11 `pkg-config fuse3 openssl --cflags --libs` -g -o efs

prod: $(FILESYSTEM_FILES)
	$(CC) -Wall $(FILESYSTEM_FILES) -std=gnu11 `pkg-config fuse3 openssl --cflags --libs` -o efs

mount: prod
	-rm -vrf $(MOUNT_POINT)
	-mkdir -p $(MOUNT_POINT)
	-fusermount -u $(MOUNT_POINT)
	./efs -d -f -P 12345678 -S $(STORE_POINT) -o auto_unmount $(MOUNT_POINT) 

init:
	-mkdir -p $(MOUNT_POINT)
	-mkdir -p $(STORE_POINT)

all: clean init efs

clean:
	-fusermount -u $(MOUNT_POINT)
	-rm -r $(MOUNT_POINT)
	-rm -r $(STORE_POINT)
	-rm efs