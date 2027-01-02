#!/usr/bin/env python3
"""Exercise the 4.9 SUSFS UID filters, marked storage views and directory actors.

Credentials, VFS and RCU are mocked; this does not test Android SELinux or the
syscall ABI. The tests cover validation, publication, rollback, refresh and actor errors.
"""
import argparse
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import tempfile


PREFIX = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
typedef uint64_t u64;
typedef unsigned int gfp_t;
#define __user
#define CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER 1
#define __rcu
#define GFP_KERNEL 1
#define __GFP_NOWARN 2
#define __GFP_NORETRY 4
#define PAGE_SIZE 4096
#define LOOKUP_FOLLOW 1
#define STATX_BASIC_STATS 0x7ff
#define SUSFS_UID_FILTER_MIN_UID 10000
#define SUSFS_UID_FILTER_MAX_UID 19999
#define SUSFS_UID_FILTER_UID_NUM 10000
#define SUSFS_UID_FILTER_BITMAP_LEN ((10000 + 63) / 64)
#define SUSFS_APP_STR_BUF_SIZE 65535
#define SUSFS_LOGE(...) ((void)0)
#define SUSFS_LOGI(...) ((void)0)
#define likely(x) (x)
#define READ_ONCE(x) (x)
#define DEFINE_MUTEX(name) int name
#define lockdep_is_held(p) (*(p))
#define mutex_lock(p) do { assert(!*(p)); *(p)=1; } while(0)
#define mutex_unlock(p) do { assert(*(p)); *(p)=0; } while(0)
struct rcu_head { int unused; };
static int rcu_depth;
#define rcu_read_lock() (rcu_depth++)
#define rcu_read_unlock() (rcu_depth--)
#define rcu_dereference(p) (assert(rcu_depth > 0), (p))
#define rcu_dereference_protected(p, cond) (assert(cond), (p))
#define rcu_assign_pointer(p, v) ((p)=(v))
static int allocations, fail_allocation, live_allocations;
static void *allocate(size_t size) {
    allocations++;
    if (fail_allocation && allocations >= fail_allocation) return NULL;
    void *p=calloc(1,size); assert(p); live_allocations++; return p;
}
static void release(void *p) { if(p) {live_allocations--; free(p);} }
#define kzalloc(size,flags) allocate(size)
#define vzalloc(size) allocate(size)
#define vmalloc(size) allocate(size)
#define vfree(p) release(p)
#define kfree(p) release(p)
#define kvfree(p) release(p)
/* 4.9 kfree_rcu() dereferences its argument; unlike 6.1 it rejects NULL. */
#define kfree_rcu(p,member) do { assert(p); release(p); } while(0)
struct cred { int domain; };
static int current_domain, deny_domain;
static struct cred *prepare_creds(void) {
    struct cred *p=allocate(sizeof(*p)); if(p) p->domain=current_domain; return p;
}
static void abort_creds(struct cred *p) { release(p); }
static void commit_creds(struct cred *p) { current_domain=p->domain; release(p); }
static void setup_selinux(const char *name, struct cred *p) { p->domain=!deny_domain; }
static bool susfs_is_current_ksu_domain(void) { return current_domain==1; }
struct file { int unused; };
static struct file *filp_open(const char *, int, int);
static int filp_close(struct file *, void *);
#define file_inode(p) (p)
static loff_t i_size_read(struct file *);
static int kernel_read(struct file *, loff_t, char *, unsigned long);
static int kstrtoul(const char *s, unsigned int base, unsigned long *value) {
    char *end; errno=0;
    if(!s || !*s || *s=='-')return -EINVAL;
    *value=strtoul(s,&end,base);
    return errno || end==s || *end ? -EINVAL : 0;
}
#define scnprintf snprintf
static char *strim(char *s) {
    while(isspace((unsigned char)*s))s++;
    size_t n=strlen(s); while(n && isspace((unsigned char)s[n-1]))s[--n]=0; return s;
}
static void set_bit(unsigned int bit, unsigned long *bits) { bits[bit/64]|=1UL<<(bit%64); }
static int test_bit(unsigned int bit, unsigned long *bits) { return !!(bits[bit/64]&(1UL<<(bit%64))); }
typedef struct { int value; } atomic_t;
#define ATOMIC_INIT(v) {v}
static int atomic_cmpxchg(atomic_t *p,int old,int new) {int v=p->value;if(v==old)p->value=new;return v;}
static void atomic_set(atomic_t *p,int v) {p->value=v;}
static int (*queued_worker)(void *);
static int fail_thread, launched_threads;
static void *kthread_run(int (*worker)(void *),void *data,const char *name) {
    if(fail_thread) return (void *)-1L; launched_threads++; queued_worker=worker; return (void *)1;
}
#define IS_ERR(p) ((uintptr_t)(p)>=(uintptr_t)-4095)
#define PTR_ERR(p) ((long)(p))
static int fail_copy_from;
static int copy_from_user(void *out, const void *in, size_t size) {
    if(fail_copy_from)return 1; memcpy(out,in,size);return 0;
}
static int copy_to_user(void *out, const void *in, size_t size) {memcpy(out,in,size);return 0;}
struct st_susfs_priority_uid_filter { char app_strings[65535]; int err; };
"""

SUFFIX = r"""
static int alpha_uid=10001, bump_generation, beta_present=1;
static struct file mock_file;
static int open_files, fail_open, fail_read, early_eof, read_calls;
static loff_t forced_size=-1;
static const char *packages_override;
static char packages[1024];
static struct file *filp_open(const char *name,int flags,int mode) {
    assert(current_domain==1);
    assert(!strcmp(name,"/data/system/packages.list"));
    assert(flags==(O_RDONLY|O_NOATIME) && mode==0);
    if(bump_generation) {susfs_priority_app_generation++;bump_generation=0;}
    if(fail_open)return (void *)(intptr_t)-fail_open;
    if(packages_override)snprintf(packages,sizeof(packages),"%s",packages_override);
    else {
        int n=snprintf(packages,sizeof(packages),"com.alpha %d 0 /data/user/0/com.alpha\n",alpha_uid);
        if(beta_present)snprintf(packages+n,sizeof(packages)-n,"com.beta 19999 0 /data/user/0/com.beta\n");
    }
    assert(!open_files);open_files++;return &mock_file;
}
static loff_t i_size_read(struct file *file) {
    assert(file==&mock_file && open_files==1);
    return forced_size>=0 ? forced_size : (loff_t)strlen(packages);
}
static int kernel_read(struct file *file,loff_t offset,char *out,unsigned long size) {
    assert(file==&mock_file && open_files==1 && current_domain==1);
    read_calls++;
    if(fail_read)return -EIO;
    if(early_eof)return 0;
    assert(offset>=0 && (size_t)offset<=strlen(packages));
    if(size>7)size=7;
    if(size>strlen(packages)-(size_t)offset)size=strlen(packages)-(size_t)offset;
    memcpy(out,packages+offset,size);return (int)size;
}
static int filp_close(struct file *file,void *unused) {
    assert(file==&mock_file && open_files==1);open_files--;return 0;
}
static int configure(const char *names) {
    struct st_susfs_priority_uid_filter *info=calloc(1,sizeof(*info));assert(info);
    if(names)strncpy(info->app_strings,names,sizeof(info->app_strings));
    else memset(info->app_strings,'x',sizeof(info->app_strings));
    void *arg=info; susfs_set_priority_uid_filter(&arg);
    int ret=info->err;free(info);assert(current_domain==0 && !open_files);return ret;
}
static bool filtered(uid_t uid) {
    rcu_read_lock(); bool ret=susfs_is_priority_uid_filtered(uid);rcu_read_unlock();return ret;
}
static void susfs_set_avc_log_spoofing(void **p) {assert(0);}
static void susfs_get_enabled_features(void **p) {assert(0);}
static void susfs_show_variant(void **p) {assert(0);}
static void susfs_show_version(void **p) {assert(0);}
/* DISPATCH */
int main(void) {
    assert(!filtered(10001));
    susfs_parse_priority_app_strings(); assert(!queued_worker);
    assert(configure(" com.alpha ,, com.beta ")==0);
    assert(filtered(10001) && filtered(19999) && filtered(110001));
    assert(!filtered(9999) && !filtered(20000) && !filtered(1199999+1));
    assert(!strcmp(susfs_priority_app_strings," com.alpha ,, com.beta "));
    struct st_susfs_priority_uid_filter cmd={.app_strings="com.alpha,com.beta",.err=-1};
    void *arg=&cmd;assert(!ksu_handle_susfs_cmd(CMD_SUSFS_SET_PRIORITY_UID_FILTER,&arg));
    assert(!cmd.err && filtered(10001) && filtered(19999));
    puts("PASS: app ID boundaries, Android multi-user mapping and unmodified stored package list");
    for(int i=0;i<4;i++) {
        const char *bad[]={"",NULL,"../escape","com/alpha"};
        assert(configure(bad[i])<0);
        assert(filtered(10001)&&filtered(19999));
    }
    fail_copy_from=1;assert(configure("com.alpha")==-EFAULT);fail_copy_from=0;
    deny_domain=1;assert(configure("com.alpha")==-EINVAL);deny_domain=0;
    puts("PASS: empty, unterminated, traversal, invalid name, bad copy and denied domain preserve old filter");
    assert(configure("com.alpha,com.missing")==0 && filtered(10001) && !filtered(19999));
    assert(configure("com.missing")==0 && !filtered(10001) && !filtered(19999));
    assert(configure("com.alpha,com.beta")==0);
    puts("PASS: packages not installed yet are stored for later refresh without rejecting the configuration");
    int reads_before=read_calls;
    packages_override="\n \tcom.alpha \t 110001 0 /data/user/1/com.alpha\ncom.beta 19999 0 /data/user/0/com.beta";
    assert(configure("com.alpha,com.beta")==0 && filtered(10001) && filtered(19999));
    assert(read_calls>reads_before+2);
    packages_override=NULL;
    fail_open=EACCES;assert(configure("com.alpha")==-EACCES);
    fail_open=ENOENT;assert(configure("com.alpha")==-ENODATA);fail_open=0;
    fail_read=1;assert(configure("com.alpha")==-EIO);fail_read=0;
    early_eof=1;assert(configure("com.alpha")==-EIO);early_eof=0;
    forced_size=0;assert(configure("com.alpha")==-EFBIG);
    forced_size=4*1024*1024+1;assert(configure("com.alpha")==-EFBIG);forced_size=-1;
    const char *malformed[]={"com.alpha\n","com.alpha invalid\n","com.alpha 4294967296\n","com.alpha 9999\n"};
    for(unsigned int i=0;i<sizeof(malformed)/sizeof(*malformed);i++) {
        packages_override=malformed[i];assert(configure("com.alpha")==-EINVAL);
        assert(filtered(10001)&&filtered(19999));
    }
    packages_override=NULL;
    puts("PASS: short reads, whitespace, multi-user IDs and final unterminated line parse; file errors and malformed UIDs roll back");
    int baseline=live_allocations;
    for(int i=1;i<=6;i++) {
        allocations=0;fail_allocation=i;
        assert(configure("com.alpha")==-(i<=3 || i==6 ? ENOMEM : EINVAL));
        assert(live_allocations==baseline && current_domain==0);
        assert(filtered(10001)&&filtered(19999));
    }
    fail_allocation=0;
    puts("PASS: allocation failure paths free temporary state and restore original credentials");
    fail_thread=1;susfs_parse_priority_app_strings();assert(!susfs_priority_app_strings_running.value);
    fail_thread=0;susfs_parse_priority_app_strings();assert(queued_worker);
    int launches=launched_threads;susfs_parse_priority_app_strings();assert(launched_threads==launches);
    alpha_uid=10002;assert(queued_worker(NULL)==0);queued_worker=NULL;
    assert(!filtered(10001)&&filtered(10002)&&filtered(19999));
    assert(current_domain==0 && !susfs_priority_app_strings_running.value);
    puts("PASS: failed thread creation recovers; package refresh updates UID bitmap and resets worker state");
    struct susfs_priority_uid_filter_bitmap *old=priority_uid_filter_bitmap;
    bump_generation=1;alpha_uid=10003;susfs_parse_priority_app_strings();assert(queued_worker(NULL)==0);
    assert(priority_uid_filter_bitmap==old && filtered(10002)&&!filtered(10003));
    assert(live_allocations==baseline && current_domain==0);
    puts("PASS: stale refresh cannot publish over a newer configuration generation");
    allocations=0;fail_allocation=1;susfs_parse_priority_app_strings();queued_worker(NULL);
    assert(priority_uid_filter_bitmap==old && !susfs_priority_app_strings_running.value);
    assert(current_domain==0 && live_allocations==baseline);fail_allocation=0;
    fail_read=1;susfs_parse_priority_app_strings();assert(queued_worker(NULL)==-EIO);
    assert(priority_uid_filter_bitmap==old && current_domain==0 && !open_files);
    assert(!susfs_priority_app_strings_running.value && live_allocations==baseline);fail_read=0;
    beta_present=0;susfs_parse_priority_app_strings();assert(!queued_worker(NULL));
    assert(filtered(10003)&&!filtered(19999)&&!susfs_priority_app_strings_running.value);
    puts("PASS: failed refresh releases worker state; uninstalled apps are removed on the next refresh");
    release(priority_uid_filter_bitmap);release(susfs_priority_app_strings);
    assert(!live_allocations && !rcu_depth);
}
"""


SDCARDFS_TEST = r"""
#if IS_ENABLED(CONFIG_SDCARD_FS)
static void test_sdcardfs_storage_views(void)
{
    struct super_block native_sb = {0};
    struct super_block storage_sb = {.s_magic = SDCARDFS_SUPER_MAGIC};
    struct inode lower = {.i_sb = &native_sb, .i_mapping = &native_sb};
    struct sdcardfs_inode_info view = {
        .vfs_inode = {.i_sb = &storage_sb, .i_mapping = &storage_sb, .i_uid = {10002}},
        .lower_inode = &lower,
    };
    struct sdcardfs_inode_info other_view = view;

    susfs_flag_sdcardfs_lower_inode(&view.vfs_inode, "fixture");
    assert(test_bit(AS_FLAGS_SUS_PATH_SDCARDFS, &lower.i_state));
    assert(!test_bit(AS_FLAGS_SUS_PATH, &lower.i_state));

    caller_uid = 110002;
    assert(susfs_is_inode_sus_path(&other_view.vfs_inode));
    assert(!susfs_is_inode_sus_path(&lower));
    caller_uid = 10002;
    assert(!susfs_is_inode_sus_path(&other_view.vfs_inode));
    caller_uid = 110001;
    assert(!susfs_is_inode_sus_path(&other_view.vfs_inode));

    other_view.lower_inode = NULL;
    caller_uid = 110002;
    assert(!susfs_is_inode_sus_path(&other_view.vfs_inode));
    set_bit(AS_FLAGS_SUS_PATH, &other_view.vfs_inode.i_state);
    assert(susfs_is_inode_sus_path(&other_view.vfs_inode));
    puts("PASS: sdcardfs views share marks and handle owner, allowlist and missing backing inode cases");
}
#endif
"""


DIR_ACTOR_FIXTURE = r"""
#include <stddef.h>
typedef uint32_t compat_ulong_t;
typedef int32_t compat_long_t;
struct dir_context { loff_t pos; };
#define ALIGN(size, align) (((size) + (align) - 1) & ~((align) - 1))
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define __put_user(value, ptr) (*(ptr) = (value), 0)
#define signal_pending(task) (false)
#define verify_dirent_name(name, len) (0)
static struct inode *dirent_inode;
static unsigned int dirent_refs;

static struct inode *ilookup(struct super_block *sb, unsigned long ino)
{
    if (ino != 7)
        return NULL;
    assert(sb == dirent_inode->i_sb);
    dirent_refs++;
    return dirent_inode;
}

static void iput(struct inode *inode)
{
    assert(inode == dirent_inode && dirent_refs == 1);
    dirent_refs--;
}
"""


DIR_ACTOR_TEST = r"""
static void test_dir_actors(void)
{
    struct super_block sb = {0};
    struct inode inode = {.i_sb = &sb, .i_mapping = &sb, .i_state = 1UL << AS_FLAGS_SUS_PATH};
    struct getdents_callback native = {.sb = &sb};
    struct compat_getdents_callback compat = {.sb = &sb};

    caller_uid = 10002;
    dirent_inode = &inode;
    assert(filldir(&native.ctx, "marked", 6, 1, 7, 0) == 0);
    assert(compat_filldir(&compat.ctx, "marked", 6, 1, 7, 0) == 0);
    assert(!native.error && !compat.error && !native.previous && !compat.previous);
    assert(!native.count && !compat.count && !dirent_refs);

    assert(filldir(&native.ctx, "visible", 7, 2, 8, 0) == -EINVAL);
    assert(compat_filldir(&compat.ctx, "visible", 7, 2, 8, 0) == -EINVAL);
    assert(native.error == -EINVAL && compat.error == -EINVAL && !dirent_refs);
    dirent_inode = NULL;
    puts("PASS: native and compat getdents skip marked entries without consuming a short buffer");
}
"""


def dir_actor_tests(kernel, source, extract):
    fixtures = [DIR_ACTOR_FIXTURE, extract(source, "susfs_is_dirent_sus_path")]
    for file, name, dirent in (("readdir.c", "filldir", "linux_dirent"),
                               ("compat.c", "compat_filldir", "compat_linux_dirent")):
        entries = (kernel / "fs" / file).read_text()
        actor = extract(entries, name)
        fixtures.append(entries[entries.index(f"struct {dirent} {{"):entries.index(actor)])
        fixtures.append(actor)
    fixtures.append(DIR_ACTOR_TEST)
    return "\n".join(fixtures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    source = (args.source / "fs/susfs.c").read_text()
    helpers = source[source.index("#if defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)"):
                     source.index("/* sus_path */")]
    priority = source[source.index("/* priority uid filter */"):source.index("/* susfs avc log spoofing */")]
    extract = runpy.run_path(str(Path(__file__).with_name("test-selinux-cleanup.py")))["extract_function"]
    dispatch = extract((args.source / "KernelSU/kernel/supercall/dispatch.c").read_text(),
                       "ksu_handle_susfs_cmd")
    definitions = (args.source / "include/linux/susfs_def.h").read_text()
    commands = "\n".join(re.findall(r"^#define CMD_SUSFS_\w+ 0x[0-9a-fA-F]+", definitions, re.M))
    marks = "\n".join(re.findall(r"^#define AS_FLAGS_SUS_PATH(?:_SDCARDFS)? \d+$", definitions, re.M))
    for kind in ("priority", "sus_path"):
        prefix, suffix, body = PREFIX, SUFFIX, priority
        if kind == "sus_path":
            prefix = PREFIX.replace("priority", "sus_path").replace(
                "CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER", "CONFIG_KSU_SUSFS_SUS_PATH")
            suffix = SUFFIX.replace("priority", "sus_path").replace(
                "CMD_SUSFS_SET_PRIORITY_UID_FILTER", "CMD_SUSFS_SET_SUS_PATH_UID_FILTER")
            suffix = suffix.replace("susfs_is_sus_path_uid_filtered(uid)",
                                    "susfs_is_uid_allowed_for_sus_path(uid % 100000)")
            suffix = suffix.replace("assert(!filtered(10001));", """assert(!filtered(10001));
    assert(!filtered(90000) && !filtered(99000) && !filtered(199999));
    assert(!filtered(89999) && !filtered(100000));""")
            prefix += """
static void susfs_add_sus_path(void **p) { assert(0); }
static void susfs_add_sus_path_loop(void **p) { assert(0); }
#define unlikely(x) (x)
#define FUSE_SUPER_MAGIC 0x65735546
#define SDCARDFS_SUPER_MAGIC 0x5dca2df5
#define IS_ENABLED(symbol) (symbol)
struct mock_uid { uid_t val; };
struct super_block { unsigned long s_magic; };
struct inode {
    void *i_mapping;
    struct super_block *i_sb;
    unsigned long i_state;
    struct mock_uid i_uid;
};
struct fuse_inode { struct inode inode; };
static struct fuse_inode fuse;
static struct fuse_inode *get_fuse_inode(struct inode *i) { return &fuse; }
static uid_t caller_uid;
#ifdef CONFIG_SECCOMP
struct seccomp { int mode; };
static struct { struct seccomp seccomp; } task = { .seccomp = { .mode = 2 } };
#define current (&task)
static int seccomp_mode(struct seccomp *s) { return s->mode; }
#endif
static struct mock_uid current_uid(void) { return (struct mock_uid){caller_uid}; }
#if IS_ENABLED(CONFIG_SDCARD_FS)
struct sdcardfs_inode_info { struct inode vfs_inode; struct inode *lower_inode; };
static struct sdcardfs_inode_info *SDCARDFS_I(struct inode *inode)
{
    return (struct sdcardfs_inode_info *)inode;
}
static struct inode *sdcardfs_lower_inode(struct inode *inode)
{
    return SDCARDFS_I(inode)->lower_inode;
}
static bool uid_eq(struct mock_uid a, struct mock_uid b) { return a.val == b.val; }
#endif

"""
            body = source[source.index("struct susfs_sus_path_uid_filter_bitmap {"):
                          source.index("#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
                                       source.index("struct susfs_sus_path_uid_filter_bitmap {"))]
            sdcardfs = source.index("#if IS_ENABLED(CONFIG_SDCARD_FS)\nstatic void susfs_flag_sdcardfs_lower_inode(")
            body += source[sdcardfs:source.index("void susfs_add_sus_path(", sdcardfs)]
            body += extract(source.replace("__attribute__((hot)) ", ""), "susfs_is_inode_sus_path")
            body += SDCARDFS_TEST
            body += dir_actor_tests(args.source, source, extract)
            suffix = suffix.replace('int main(void) {', '''int main(void) {
    test_dir_actors();
    struct super_block sb={0};
    struct inode inode={.i_mapping=&sb,.i_sb=&sb,.i_state=1UL<<AS_FLAGS_SUS_PATH};
    caller_uid=1000;assert(!susfs_is_inode_sus_path(&inode));
    caller_uid=10001;assert(susfs_is_inode_sus_path(&inode));
#ifdef CONFIG_SECCOMP
    current->seccomp.mode=0;
    assert(!susfs_is_inode_sus_path(&inode));
    current->seccomp.mode=2;
    assert(susfs_is_inode_sus_path(&inode));
    puts("PASS: process mode guard is checked for the same UID and inode");
#endif
    caller_uid=110001;assert(susfs_is_inode_sus_path(&inode));
    caller_uid=99000;assert(susfs_is_inode_sus_path(&inode));
    caller_uid=10001;inode.i_state=0;assert(!susfs_is_inode_sus_path(&inode));
    inode.i_state=1UL<<AS_FLAGS_SUS_PATH;
''')
            suffix = suffix.replace('puts("PASS: app ID boundaries', '''caller_uid=110001;assert(!susfs_is_inode_sus_path(&inode));
    caller_uid=10002;assert(susfs_is_inode_sus_path(&inode));
    sb.s_magic=FUSE_SUPER_MAGIC;fuse.inode=inode;
    caller_uid=110001;assert(!susfs_is_inode_sus_path(&inode));
    caller_uid=10002;assert(susfs_is_inode_sus_path(&inode));
    fuse.inode.i_state=0;assert(!susfs_is_inode_sus_path(&inode));
    puts("PASS: marked native/FUSE inode visibility follows caller app ID and allowlist");
#if IS_ENABLED(CONFIG_SDCARD_FS)
    test_sdcardfs_storage_views();
#endif
    puts("PASS: app ID boundaries''')
        for sdcardfs_enabled in ((0, 1) if kind == "sus_path" else (0,)):
            for seccomp in ((False, True) if kind == "sus_path" else (False,)):
                print(f"SUSFS {kind} UID filter (CONFIG_SDCARD_FS={sdcardfs_enabled}, "
                      f"CONFIG_SECCOMP={int(seccomp)})", flush=True)
                compile_and_run(prefix + commands + "\n" + marks + "\n" + helpers + body +
                                suffix.replace("/* DISPATCH */", dispatch), sdcardfs_enabled, seccomp)


def compile_and_run(source, sdcardfs_enabled, seccomp):
    with tempfile.TemporaryDirectory(prefix="susfs-uid-") as directory:
        program = Path(directory) / "priority.c"
        executable = Path(directory) / "priority"
        program.write_text(source)
        subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
            f"-DCONFIG_SDCARD_FS={sdcardfs_enabled}",
            *(["-DCONFIG_SECCOMP=1"] if seccomp else []),
            "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-Wno-unused-variable", "-Wno-sign-compare", "-Wno-misleading-indentation",
            str(program), "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True, timeout=30)


if __name__ == "__main__":
    main()
