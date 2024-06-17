#include <fuse3/fuse_opt.h>
#include <stddef.h>

#define _DEBUG 1

#ifdef _DEBUG
#define DPRINTF(format, args...) printf("[DEBUG] " format, ##args)
#else
#define DPRINTF(format, args...)
#endif

/* #define min(a, b) ({    \
     typeof(a) _a = (a); \
     typeof(b) _b = (b); \
     _a < _b ? _a : _b;  \
 })
*/

#define min(a, b) (a < b ? a : b)
#define max(a, b) (a > b ? a : b)

#define META_DATA ((efs_meta *)fuse_get_context()->private_data)
#define EFS_OPT(t, p, v) {t, offsetof(struct efs_config, p), v}

enum FileStatus {
    IS_VALID = (1u << 0),
    IS_FILE = (1u << 1),
    IS_DIR = (1u << 2),
    IS_PHYSICAL = (1u << 3),
};

struct efs_config {
    char *password;
    char *store_point;
};

typedef struct _efs_file {
    // We choose the maximum filename length to be 255 for better memory alignment
    char stats;
    size_t size;
    unsigned char iv[16];
    unsigned char key[32];
    char name[255];
} efs_file;

typedef struct _efs_file_list {
    int len;
    int cap;
    efs_file *files;
} efs_file_list;

typedef struct _efs_metadata {
    efs_file_list file_list;
} efs_meta;
