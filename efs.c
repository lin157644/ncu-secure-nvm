#define FUSE_USE_VERSION 31

#include "efs.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <fuse3/fuse_opt.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "enc.h"

char *store_point;
char *password;

// The metadata key is derived from the password and this salt once per mount
static unsigned char meta_salt[KDF_SALT_LEN];
static unsigned char meta_key[32];

struct efs_config config;

static struct fuse_opt efs_opts[] = {
    EFS_OPT("password=%s", password, 0),
    EFS_OPT("--password %s", password, 0),
    EFS_OPT("-P %s", password, 0),
    EFS_OPT("store=%s", store_point, 0),
    EFS_OPT("--store %s", store_point, 0),
    EFS_OPT("-S %s", store_point, 0),
    FUSE_OPT_END,
};

efs_file *list_add(efs_file_list *list, efs_file *file) {
    if (list->len == list->cap) {
        list->cap *= 2;
        list->files = (efs_file *)realloc(list->files, list->cap * sizeof(efs_file));
    }
    list->files[list->len] = *file;
    list->len++;
    return &list->files[list->len - 1];
}

int list_del(efs_file_list *list, efs_file *file) {
    for (int i = 0; i < list->len; i++) {
        if (strcmp(list->files[i].name, file->name) == 0) {
            for (int j = i; j < list->len - 1; j++) {
                list->files[j] = list->files[j + 1];
            }
            list->len--;
            return 0;
        }
    }
    return -1;
}

bool list_is_empty(efs_file_list *list) {
    return list->len == 0;
}

char *prefix_path(const char *path) {
    assert(store_point != NULL);
    size_t len = strlen(path) + strlen(store_point) + 1;
    char *root_dir = malloc(len * sizeof(char));

    strcpy(root_dir, store_point);
    strcat(root_dir, path);

    return root_dir;
}

/**
 * @brief Check if the path fits in efs_file.name, including the null terminator
 *
 * @param path
 * @return bool
 */
bool is_name_too_long(const char *path) {
    return strlen(path + 1) >= sizeof(((efs_file *)0)->name);
}

/**
 * @brief Add a directory to the file list
 *
 * @param dir_name
 */
void add_dir(const char *dir_name) {
    dir_name++;  // Eliminating "/" in the path
    efs_file *dir = list_add(&META_DATA->file_list, &(efs_file){.stats = IS_VALID | IS_DIR, .size = 0});
    strcpy(dir->name, dir_name);
}

/**
 * @brief Check if the given path is a directory
 *
 * @param path
 * @return int
 */
bool is_dir(const char *path) {
    path++;  // Eliminating "/" in the path

    efs_file_list *file_list = &META_DATA->file_list;

    for (int i = 0; i < file_list->len; i++) {
        if (file_list->files[i].stats & IS_VALID && file_list->files[i].stats & IS_DIR && strcmp(file_list->files[i].name, path) == 0) {
            return true;
        }
    }

    return false;
}

/**
 * @brief Add a file to the file list
 *
 * @param filename
 */
void add_file(const char *filename) {
    filename++;  // Eliminating "/" in the path
    DPRINTF("add_file(%s)\n", filename);
    efs_file *file;
    unsigned char key[32], iv[16];

    generate_aes_key(key);
    generate_aes_iv(iv);

    efs_file_list *file_list = &META_DATA->file_list;

    file = list_add(file_list, &(efs_file){.stats = IS_VALID | IS_FILE, .size = 0});
    strcpy(file->name, filename);
    memcpy(file->key, key, 32);
    memcpy(file->iv, iv, 16);

    printf("File: %s", file->name);
}

/**
 * @brief Get the efs_file pointer to a file of the given path
 *
 * @param path
 * @return Pointer to the efs_file, NULL if not found
 */
efs_file *get_file_ptr(const char *path) {
    path++;  // Eliminating "/" in the path

    efs_file_list *file_list = &META_DATA->file_list;
    for (int i = 0; i < file_list->len; i++) {
        if (file_list->files[i].stats & IS_VALID && file_list->files[i].stats & IS_FILE && strcmp(file_list->files[i].name, path) == 0) {
            return &file_list->files[i];
        }
    }

    return NULL;
}

/**
 * @brief Get the efs_file pointer to a directory of the given path
 *
 * @param path
 * @return Pointer to the efs_file, NULL if not found
 */
efs_file *get_dir_ptr(const char *path) {
    path++;  // Eliminating "/" in the path

    efs_file_list *file_list = &META_DATA->file_list;
    for (int i = 0; i < file_list->len; i++) {
        if (file_list->files[i].stats & IS_VALID && file_list->files[i].stats & IS_DIR && strcmp(file_list->files[i].name, path) == 0) {
            return &file_list->files[i];
        }
    }

    return NULL;
}

bool write_to_file(const char *path, const unsigned char *new_content, size_t size) {
    efs_file *file = get_file_ptr(path);

    if (file == NULL)  // No such file
        return false;

    char *full_path = prefix_path(path);

    FILE *fp = fopen(full_path, "w");

    if (fp == NULL) {
        // File open error
        perror("fopen");
        return false;
    }

    fwrite(new_content, 1, size, fp);
    file->stats |= IS_PHYSICAL;

    fclose(fp);

    return true;
}

static int efs_getattr(const char *path, struct stat *st, struct fuse_file_info *ffi) {
    DPRINTF("getattr(%s)\n", path);

    st->st_uid = getuid();      // The owner of the file/directory is the user who mounted the filesystem
    st->st_gid = getgid();      // The group of the file/directory is the same as the group of the user who mounted the filesystem
    st->st_atime = time(NULL);  // The last "a"ccess of the file/directory is right now
    st->st_mtime = time(NULL);  // The last "m"odification of the file/directory is right now

    efs_file *file = NULL;

    if (strcmp(path, "/") == 0 || is_dir(path) == 1) {
        st->st_mode = S_IFDIR | 0755;
        st->st_nlink = 2;  // Why "two" hardlinks instead of "one"? The answer is here: http://unix.stackexchange.com/a/101536
    } else if ((file = get_file_ptr(path)) != NULL) {
        st->st_mode = S_IFREG | 0644;
        st->st_nlink = 1;
        st->st_size = file->size;
    } else {
        return -ENOENT;
    }

    return 0;
}

static int efs_readdir(const char *path, void *buffer, fuse_fill_dir_t filler, off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags frf) {
    DPRINTF("readdir(%s)\n", path);

    efs_file_list file_list = META_DATA->file_list;

    filler(buffer, ".", NULL, 0, 0);   // Current Directory
    filler(buffer, "..", NULL, 0, 0);  // Parent Directory

    if (strcmp(path, "/") == 0)  // If the user is trying to show the files/directories of the root directory show the following
    {
        for (int i = 0; i < file_list.len; i++) {
            char *pos = strrchr(file_list.files[i].name, '/');
            // If there's no slash in path, it's in the root directory
            if (pos == NULL)
                filler(buffer, file_list.files[i].name, NULL, 0, 0);
        }
        return 0;
    } else if (is_dir(path)) {
        for (int i = 0; i < file_list.len; i++) {
            char *pos = strrchr(file_list.files[i].name, '/');

            if (pos == NULL)
                continue;

            if (strncmp(file_list.files[i].name, path + 1, pos - file_list.files[i].name) == 0) {
                // DPRINTF("filler: %s\n", pos + 1);
                filler(buffer, pos + 1, NULL, 0, 0);
            }
        }
        return 0;
    }

    return -ENOENT;
}

/**
 * @brief Get the length of the file
 * @details This function assumes that the file pointer is valid and opened
 *
 * @param fp
 * @return size_t
 */
size_t get_file_length(FILE *fp) {
    int file_pos = ftell(fp);
    fseek(fp, 0L, SEEK_END);
    size_t file_len = ftell(fp);
    fseek(fp, file_pos, SEEK_SET);
    return file_len;
}

static int efs_read(const char *path, char *buffer, size_t size, off_t offset, struct fuse_file_info *fi) {
    efs_file *file = get_file_ptr(path);

    if (file == NULL)
        return -errno;

    if (offset >= file->size || (file->stats & IS_PHYSICAL) == 0)
        return 0;

    FILE *fp = fopen(prefix_path(path), "r");
    if (fp == NULL)
        // File does not exist
        return -errno;
    int file_len = get_file_length(fp);

    // For AES the block size is 128 bits or 16 bytes
    // The decrypted text should always be less than the encrypted text
    unsigned char *content = (unsigned char *)malloc(file_len);
    unsigned char *decrypted_text = (unsigned char *)calloc(sizeof(char), file_len);
    fread(content, 1, file_len, fp);
    fclose(fp);
    int decrypted_text_len = decrypt(content, file_len, file->key, file->iv, decrypted_text);

    int read_len = min(size, file->size - offset);
    assert(decrypted_text_len <= file_len);
    memcpy(buffer, decrypted_text + offset, read_len);

    free(content);
    free(decrypted_text);

    return read_len;
}

static int efs_mkdir(const char *path, mode_t mode) {
    if (is_dir(path) == 1) {
        return -EEXIST;
    }

    if (is_name_too_long(path)) {
        return -ENAMETOOLONG;
    }

    add_dir(path);

    int status = mkdir(prefix_path(path), 0777);
    if (status == -1) {
        perror("mkdir");
        return -errno;
    }

    return 0;
}

static int efs_mknod(const char *path, mode_t mode, dev_t rdev) {
    if (get_file_ptr(path) != NULL) {
        return -EEXIST;
    }

    if (is_name_too_long(path)) {
        return -ENAMETOOLONG;
    }

    add_file(path);

    return 0;
}

static int efs_write(const char *path, const char *buffer, size_t size, off_t offset, struct fuse_file_info *info) {
    DPRINTF("write(%s)\n", path);

    efs_file *file = get_file_ptr(path);
    if (file == NULL) {
        return -ENOENT;
    }

    unsigned char *plain_data, *ciphertext;
    int plain_data_len = 0;

    if (file->stats & IS_PHYSICAL) {
        FILE *fp = fopen(prefix_path(path), "r");
        if (fp == NULL) {
            perror("fopen");
            return -errno;
        }

        int physical_file_len = get_file_length(fp);

        // file_size = max(get_file_length(fp), offset + size);
        plain_data = (unsigned char *)calloc(max(physical_file_len, offset + size), sizeof(char));
        ciphertext = (unsigned char *)malloc(AES_CIPHERTEXT_LEN(max(physical_file_len, offset + size)));
        fread(ciphertext, 1, physical_file_len, fp);
        plain_data_len = decrypt(ciphertext, get_file_length(fp), file->key, file->iv, plain_data);
        memcpy(plain_data + offset, buffer, size);
        // The write may extend the file
        plain_data_len = max(plain_data_len, offset + size);
        fclose(fp);
    } else {
        // To prevent the offset != 0 case
        plain_data = (unsigned char *)calloc(offset + size, sizeof(char));
        ciphertext = (unsigned char *)malloc(AES_CIPHERTEXT_LEN(offset + size));
        memcpy(plain_data + offset, buffer, size);
        plain_data_len = offset + size;
    }

    int cipher_len = encrypt((const unsigned char *)plain_data, plain_data_len, file->key, file->iv, ciphertext);

    write_to_file(path, (unsigned char *)ciphertext, cipher_len);

    free(ciphertext);
    free(plain_data);

    // Update the metadata
    file->size = max(plain_data_len, offset + size);

    return size;
}

/** Change the size of a file
 *  The content is padded with zeros when the file grows.
 */
static int efs_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    DPRINTF("truncate(%s)\n", path);

    efs_file *file = get_file_ptr(path);
    if (file == NULL) {
        return -ENOENT;
    }

    if (size == file->size) {
        return 0;
    }

    unsigned char *plain_data;

    if (file->stats & IS_PHYSICAL) {
        char *full_path = prefix_path(path);
        FILE *fp = fopen(full_path, "r");
        free(full_path);
        if (fp == NULL) {
            perror("fopen");
            return -errno;
        }

        int physical_file_len = get_file_length(fp);

        unsigned char *old_ciphertext = (unsigned char *)malloc(physical_file_len);
        plain_data = (unsigned char *)calloc(max(physical_file_len, size), sizeof(char));
        fread(old_ciphertext, 1, physical_file_len, fp);
        fclose(fp);
        decrypt(old_ciphertext, physical_file_len, file->key, file->iv, plain_data);
        free(old_ciphertext);
    } else {
        plain_data = (unsigned char *)calloc(size, sizeof(char));
    }

    unsigned char *ciphertext = (unsigned char *)malloc(AES_CIPHERTEXT_LEN(size));
    int cipher_len = encrypt(plain_data, size, file->key, file->iv, ciphertext);
    bool written = write_to_file(path, ciphertext, cipher_len);

    free(ciphertext);
    free(plain_data);

    if (!written) {
        return -EIO;
    }

    file->size = size;

    return 0;
}

static int efs_unlink(const char *path) {
    DPRINTF("unlink(%s)\n", path);

    efs_file *file = get_file_ptr(path);
    if (file == NULL) {
        return -ENOENT;
    }

    // list_del() shifts the list, so file must not be used after it
    if (file->stats & IS_PHYSICAL) {
        int status = unlink(prefix_path(path));
        if (status == -1) {
            perror("unlink");
            return -errno;
        }
    }

    list_del(&META_DATA->file_list, file);

    return 0;
}

static int efs_open(const char *path, struct fuse_file_info *fi) {
    DPRINTF("open(%s)\n", path);

    // Store the file handler in fi->fh

    // libfuse passes O_TRUNC to open() instead of calling truncate()
    if (fi->flags & O_TRUNC) {
        return efs_truncate(path, 0, fi);
    }

    return 0;
}

/** Release an open file
 *  Release is called when FUSE is done with the file.
 */
static int efs_release(const char *path, struct fuse_file_info *fi) {
    DPRINTF("release(%s)\n", path);
    // Close the file handler in fi->fh

    return 0;
}

static int efs_rmdir(const char *path) {
    DPRINTF("rmdir(%s)\n", path);

    efs_file *dir = get_dir_ptr(path);
    if (dir == NULL) {
        // Directory does not exist in metadata
        return -ENOENT;
    }
    efs_file_list *file_list = &META_DATA->file_list;

    list_del(file_list, dir);

    int status = rmdir(prefix_path(path));
    if (status == -1) {
        perror("rmdir");
        return -errno;
    }

    return 0;
}

static int efs_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    DPRINTF("create(%s)\n", path);

    int status = efs_mknod(path, mode, 0);
    if (status != 0) {
        return status;
    }

    return efs_open(path, fi);
}

/**
 * @brief Set file access and modification times.
 *
 * This is only a stub allowing the touch command to work.
 */
static int efs_utimens(const char *path, const struct timespec tv[2],
                       struct fuse_file_info *fi) {
    return 0;
}

bool load_metadata(efs_meta *metadata) {
    // Load metadata from disk decrypting it with the key derived from the password
    // Layout: salt | IV | ciphertext
    FILE *meta_file = fopen(prefix_path("/efs.metadata"), "r");
    if (meta_file == NULL) {
        perror("fopen");
        return false;
    }

    int file_size = get_file_length(meta_file);
    if (file_size == 0) {
        fclose(meta_file);
        return false;
    }

    unsigned char iv[16];

    unsigned char *cyphered_data = (unsigned char *)malloc(file_size);
    unsigned char *plain_data = (unsigned char *)malloc(file_size);
    fread(meta_salt, 1, KDF_SALT_LEN, meta_file);
    fread(iv, 1, 16, meta_file);
    int cyphered_data_len = fread(cyphered_data, 1, file_size, meta_file);
    fclose(meta_file);

    derive_key(password, meta_salt, meta_key);
    int plain_data_len = decrypt(cyphered_data, cyphered_data_len, meta_key, iv, plain_data);
    memcpy(metadata, plain_data, sizeof(efs_meta));
    metadata->file_list.files = (efs_file *)calloc(metadata->file_list.cap, sizeof(efs_file));
    assert(metadata->file_list.cap * sizeof(efs_file) + sizeof(efs_meta) == plain_data_len);
    memcpy(metadata->file_list.files, plain_data + sizeof(efs_meta), metadata->file_list.cap * sizeof(efs_file));
    free(cyphered_data);
    free(plain_data);
    return true;
}

void *efs_init(struct fuse_conn_info *conn, struct fuse_config *conf) {
    password = config.password;
    store_point = realpath(config.store_point, NULL);
    
    // Create metadata
    efs_meta *metadata = (efs_meta *)calloc(1, sizeof(efs_meta));

    if (access(prefix_path("/efs.metadata"), F_OK | R_OK | W_OK) != 0 || !load_metadata(metadata)) {
        generate_salt(meta_salt);
        derive_key(password, meta_salt, meta_key);
        metadata->file_list.files = (efs_file *)calloc(128, sizeof(efs_file));
        metadata->file_list.cap = 128;
        metadata->file_list.len = 0;
    }

    return metadata;
}

void efs_destory(void *private_data) {
    // Free and write back metadata

    // Generate different IV each time we store metadata
    unsigned char iv[16];
    generate_aes_iv(iv);

    int total_size = sizeof(efs_meta) + META_DATA->file_list.cap * sizeof(efs_file);

    unsigned char *plain_data = (unsigned char *)malloc(total_size);
    unsigned char *cyphered_data = (unsigned char *)malloc(AES_CIPHERTEXT_LEN(total_size));

    FILE *meta_file = fopen(prefix_path("/efs.metadata"), "w");
    if (meta_file == NULL) {
        perror("fopen");
    }

    memcpy(plain_data, META_DATA, sizeof(efs_meta));
    memcpy(plain_data + sizeof(efs_meta), META_DATA->file_list.files, META_DATA->file_list.cap * sizeof(efs_file));

    int cyphered_data_len = encrypt(plain_data, total_size, meta_key, iv, cyphered_data);

    fwrite(meta_salt, 1, KDF_SALT_LEN, meta_file);
    fwrite(iv, 1, 16, meta_file);
    fwrite(cyphered_data, 1, cyphered_data_len, meta_file);

    fclose(meta_file);
    free(private_data);
    free(store_point);
    free(plain_data);
    free(cyphered_data);
}

static struct fuse_operations operations = {
    .init = efs_init,
    .destroy = efs_destory,

    .getattr = efs_getattr,

    /* Create, read and write files */
    .mknod = efs_mknod,
    .read = efs_read,
    .write = efs_write,
    .truncate = efs_truncate,
    .create = efs_create, /* Optional: mknod() + open() */
    .unlink = efs_unlink, /* Remove a file */

    /* Open and close files */
    .open = efs_open,
    .release = efs_release,

    /* Directories */
    .readdir = efs_readdir,
    .mkdir = efs_mkdir,
    .rmdir = efs_rmdir,

    .utimens = efs_utimens,
};

static int efs_opt_proc(void *data, const char *arg, int key, struct fuse_args *outargs) {
    printf("arg: %s\n", arg);
    return 1;
}

int main(int argc, char *argv[]) {
    umask(0);
    
    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    memset(&config, 0, sizeof(config));
    fuse_opt_parse(&args, &config, efs_opts, efs_opt_proc);
    if (config.password == NULL || config.store_point == NULL) {
        fprintf(stderr, "Usage: %s -P <password> -S <store> [FUSE options] <mount point>\n", argv[0]);
        return 1;
    }
    return fuse_main(args.argc, args.argv, &operations, NULL);
}
