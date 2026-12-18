// SPDX-License-Identifier: GPL-2.0-only
/*
 * KUnit tests for the reference count of a dentry.
 *
 * The tests work on the dentries of a pseudo filesystem of their own. Every
 * test ends with the unmount and expects all dentries and inodes to be gone
 * afterwards, whatever it did to the counts.
 */
#include <kunit/test.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/pseudo_fs.h>
#include <linux/prandom.h>

#define DCACHE_TEST_MAGIC	0x64636b75

/* All dentries but the root, which is made before the filesystem has ->d_op. */
static atomic_t dcache_test_dentries;
static atomic_t dcache_test_inodes;
static bool dcache_test_killed;

static int dcache_test_d_init(struct dentry *dentry)
{
	atomic_inc(&dcache_test_dentries);
	return 0;
}

static void dcache_test_d_release(struct dentry *dentry)
{
	atomic_dec(&dcache_test_dentries);
}

static const struct dentry_operations dcache_test_dops = {
	.d_init		= dcache_test_d_init,
	.d_release	= dcache_test_d_release,
};

static void dcache_test_evict_inode(struct inode *inode)
{
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	atomic_dec(&dcache_test_inodes);
}

static const struct super_operations dcache_test_sops = {
	.statfs		= simple_statfs,
	.evict_inode	= dcache_test_evict_inode,
};

static int dcache_test_init_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx;

	ctx = init_pseudo(fc, DCACHE_TEST_MAGIC);
	if (!ctx)
		return -ENOMEM;
	ctx->ops = &dcache_test_sops;
	ctx->dops = &dcache_test_dops;
	return 0;
}

static void dcache_test_kill_sb(struct super_block *sb)
{
	kill_anon_super(sb);
	dcache_test_killed = true;
}

static struct file_system_type dcache_test_fs_type = {
	.name			= "dcache_kunit",
	.init_fs_context	= dcache_test_init_fs_context,
	.kill_sb		= dcache_test_kill_sb,
};

static struct inode *dcache_test_new_inode(struct kunit *test,
					   struct super_block *sb, umode_t mode)
{
	struct inode *inode;

	inode = new_inode(sb);
	KUNIT_ASSERT_NOT_NULL(test, inode);
	atomic_inc(&dcache_test_inodes);
	inode->i_ino = get_next_ino();
	inode->i_mode = mode;
	if (S_ISDIR(mode))
		inode->i_op = &simple_dir_inode_operations;
	simple_inode_init_ts(inode);
	return inode;
}

/* Returns a hashed positive dentry with one reference. */
static struct dentry *dcache_test_create(struct kunit *test,
					 struct dentry *parent,
					 const char *name, umode_t mode)
{
	struct dentry *dentry;

	dentry = d_alloc_name(parent, name);
	KUNIT_ASSERT_NOT_NULL(test, dentry);
	d_add(dentry, dcache_test_new_inode(test, parent->d_sb, mode));
	return dentry;
}

static struct dentry *dcache_test_lookup(struct dentry *parent, const char *name)
{
	struct qstr q = QSTR(name);

	q.hash = full_name_hash(parent, q.name, q.len);
	return d_lookup(parent, &q);
}

/* What path lookup does when it leaves RCU mode. */
static bool dcache_test_get_rcu(struct dentry *dentry)
{
	guard(rcu)();
	return dget_not_dead(dentry);
}

static bool dcache_test_on_lru(struct dentry *dentry)
{
	guard(spinlock)(&dentry->d_lock);
	return (dentry->d_flags & (DCACHE_LRU_LIST | DCACHE_SHRINK_LIST)) ==
	       DCACHE_LRU_LIST;
}

/* One pass of the shrinker over the LRU of the filesystem. */
static void dcache_test_prune(struct super_block *sb)
{
	struct shrink_control sc = {
		.gfp_mask	= GFP_KERNEL,
	};
	int nid;

	for_each_node(nid) {
		sc.nid = nid;
		sc.nr_to_scan = 1024;
		prune_dcache_sb(sb, &sc);
	}
}

static int dcache_test_init(struct kunit *test)
{
	struct vfsmount *mnt;

	atomic_set(&dcache_test_dentries, 0);
	/* the root inode isn't ours to count but we see it go */
	atomic_set(&dcache_test_inodes, 1);
	dcache_test_killed = false;
	mnt = kern_mount(&dcache_test_fs_type);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, mnt);
	test->priv = mnt;
	return 0;
}

static void dcache_test_exit(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;

	if (IS_ERR_OR_NULL(mnt))
		return;
	kern_unmount(mnt);
	KUNIT_EXPECT_TRUE(test, dcache_test_killed);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 0);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_inodes), 0);
}

/* Every way to take a reference counts one and dput() drops one. */
static void dcache_test_count(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dentry *dentry, *found;

	dentry = dcache_test_create(test, mnt->mnt_root, "count", S_IFREG | 0600);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	KUNIT_EXPECT_FALSE(test, d_dead(dentry));

	KUNIT_EXPECT_PTR_EQ(test, dget(dentry), dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 2);

	KUNIT_EXPECT_TRUE(test, dcache_test_get_rcu(dentry));
	KUNIT_EXPECT_EQ(test, d_count(dentry), 3);

	spin_lock(&dentry->d_lock);
	dget_dlock(dentry);
	spin_unlock(&dentry->d_lock);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 4);

	found = dcache_test_lookup(mnt->mnt_root, "count");
	KUNIT_EXPECT_PTR_EQ(test, found, dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 5);

	found = dget_parent(dentry);
	KUNIT_EXPECT_PTR_EQ(test, found, mnt->mnt_root);
	dput(found);

	found = d_find_any_alias(d_inode(dentry));
	KUNIT_EXPECT_PTR_EQ(test, found, dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 6);

	found = d_find_alias(d_inode(dentry));
	KUNIT_EXPECT_PTR_EQ(test, found, dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 7);

	for (int i = 6; i >= 0; i--) {
		dput(dentry);
		if (i)
			KUNIT_EXPECT_EQ(test, d_count(dentry), i);
	}
}

/* A directory holds one reference for as long as it has children. */
static void dcache_test_children(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dentry *dir, *a, *b;

	dir = dcache_test_create(test, mnt->mnt_root, "dir", S_IFDIR | 0700);
	KUNIT_EXPECT_EQ(test, d_count(dir), 1);
	a = dcache_test_create(test, dir, "a", S_IFREG | 0600);
	KUNIT_EXPECT_EQ(test, d_count(dir), 2);
	b = dcache_test_create(test, dir, "b", S_IFREG | 0600);
	KUNIT_EXPECT_EQ(test, d_count(dir), 2);

	/* an unhashed dentry isn't kept */
	d_drop(a);
	dput(a);
	KUNIT_EXPECT_EQ(test, d_count(dir), 2);
	d_drop(b);
	dput(b);
	KUNIT_EXPECT_EQ(test, d_count(dir), 1);

	/* the last child takes an unused parent with it */
	a = dcache_test_create(test, dir, "a", S_IFREG | 0600);
	d_drop(dir);
	dput(dir);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 2);
	d_drop(a);
	dput(a);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 0);
}

/*
 * A dentry without references stays around on the LRU, a lookup brings it
 * back and the shrinker only takes what nobody uses.
 */
static void dcache_test_lru(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct super_block *sb = mnt->mnt_sb;
	struct dentry *dentry, *found;

	dentry = dcache_test_create(test, mnt->mnt_root, "lru", S_IFREG | 0600);
	KUNIT_EXPECT_FALSE(test, dcache_test_on_lru(dentry));
	dput(dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 0);
	KUNIT_EXPECT_FALSE(test, d_dead(dentry));
	KUNIT_EXPECT_TRUE(test, dcache_test_on_lru(dentry));

	/* from no references to one, without ->d_lock and with it */
	KUNIT_EXPECT_TRUE(test, dcache_test_get_rcu(dentry));
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	dput(dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 0);
	found = dcache_test_lookup(mnt->mnt_root, "lru");
	KUNIT_EXPECT_PTR_EQ(test, found, dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);

	/* in use: the shrinker takes it off the LRU and leaves it alone */
	KUNIT_EXPECT_TRUE(test, dcache_test_on_lru(dentry));
	dcache_test_prune(sb);
	KUNIT_EXPECT_FALSE(test, dcache_test_on_lru(dentry));
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	KUNIT_EXPECT_FALSE(test, d_dead(dentry));

	/* and the last dput() puts it back */
	dput(dentry);
	KUNIT_EXPECT_TRUE(test, dcache_test_on_lru(dentry));
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 1);

	/* unused: two passes, the first one clears DCACHE_REFERENCED */
	dput(dcache_test_lookup(mnt->mnt_root, "lru"));
	dcache_test_prune(sb);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 1);
	dcache_test_prune(sb);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 0);
	KUNIT_EXPECT_NULL(test, dcache_test_lookup(mnt->mnt_root, "lru"));
}

/* A dead dentry doesn't give out references anymore. */
static void dcache_test_dead(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dentry *dir, *dentry;
	LIST_HEAD(list);

	dir = dcache_test_create(test, mnt->mnt_root, "dir", S_IFDIR | 0700);
	dentry = dcache_test_create(test, dir, "dead", S_IFREG | 0600);
	dput(dentry);

	/*
	 * A dentry that is on somebody's shrink list when it is killed is
	 * left for the owner of the list to free. So put it on ours and
	 * have it killed.
	 */
	spin_lock(&dentry->d_lock);
	KUNIT_EXPECT_TRUE(test, __move_to_shrink_list(dentry, &list));
	spin_unlock(&dentry->d_lock);
	shrink_dcache_parent(dir);

	KUNIT_EXPECT_TRUE(test, d_dead(dentry));
	KUNIT_EXPECT_EQ(test, d_count(dentry), 0);
	KUNIT_EXPECT_FALSE(test, dcache_test_get_rcu(dentry));
	KUNIT_EXPECT_FALSE(test, dcache_test_get_rcu(dentry));
	KUNIT_EXPECT_TRUE(test, d_dead(dentry));
	spin_lock(&dentry->d_lock);
	KUNIT_EXPECT_FALSE(test, __move_to_shrink_list(dentry, &list));
	KUNIT_EXPECT_FALSE(test, d_idle(dentry));
	spin_unlock(&dentry->d_lock);
	KUNIT_EXPECT_NULL(test, dcache_test_lookup(dir, "dead"));

	shrink_dentry_list(&list);
	KUNIT_EXPECT_EQ(test, d_count(dir), 1);
	dput(dir);
}

/* d_delete() only turns a dentry negative that nobody else uses. */
static void dcache_test_delete(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dentry *dentry, *other;

	dentry = dcache_test_create(test, mnt->mnt_root, "only", S_IFREG | 0600);
	d_delete(dentry);
	KUNIT_EXPECT_TRUE(test, d_really_is_negative(dentry));
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_inodes), 1);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	/* nothing is left frozen */
	KUNIT_EXPECT_TRUE(test, dcache_test_get_rcu(dentry));
	KUNIT_EXPECT_EQ(test, atomic_long_read(&dentry->__d_count), 2);
	dput(dentry);
	d_drop(dentry);
	dput(dentry);

	dentry = dcache_test_create(test, mnt->mnt_root, "busy", S_IFREG | 0600);
	other = dget(dentry);
	d_delete(dentry);
	KUNIT_EXPECT_TRUE(test, d_really_is_positive(dentry));
	KUNIT_EXPECT_TRUE(test, d_unhashed(dentry));
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_inodes), 2);
	KUNIT_EXPECT_EQ(test, atomic_long_read(&dentry->__d_count), 2);
	dput(other);
	dput(dentry);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_inodes), 1);
}

struct dcache_test_thread {
	struct dentry *dentry;
	struct completion go;
	struct completion done;
	bool ret;
};

static int dcache_test_get_fn(void *data)
{
	struct dcache_test_thread *t = data;

	wait_for_completion(&t->go);
	t->ret = dcache_test_get_rcu(t->dentry);
	complete(&t->done);
	return 0;
}

static int dcache_test_put_fn(void *data)
{
	struct dcache_test_thread *t = data;

	wait_for_completion(&t->go);
	dput(t->dentry);
	complete(&t->done);
	return 0;
}

static void dcache_test_thread_start(struct kunit *test,
				     struct dcache_test_thread *t,
				     int (*fn)(void *), struct dentry *dentry)
{
	struct task_struct *task;

	t->dentry = dentry;
	t->ret = false;
	init_completion(&t->go);
	init_completion(&t->done);
	task = kthread_run(fn, t, "dcache_kunit");
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, task);
}

/*
 * While the count is frozen nobody gets a reference without ->d_lock and
 * a thread that drops one waits for ->d_lock.
 */
static void dcache_test_freeze(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dcache_test_thread get, put;
	struct dentry *dentry;
	unsigned long count;

	dentry = dcache_test_create(test, mnt->mnt_root, "frozen", S_IFREG | 0600);
	dget(dentry);
	dget(dentry);
	dcache_test_thread_start(test, &get, dcache_test_get_fn, dentry);
	dcache_test_thread_start(test, &put, dcache_test_put_fn, dentry);

	spin_lock(&dentry->d_lock);
	KUNIT_EXPECT_EQ(test, d_count_freeze(dentry), 3);
	KUNIT_EXPECT_LT(test, atomic_long_read(&dentry->__d_count), 0);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 3);
	KUNIT_EXPECT_FALSE(test, d_dead(dentry));
	/* a holder may still clone its reference */
	dget(dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 4);

	/* let the two loose and give them time to run into ->d_lock */
	complete(&get.go);
	complete(&put.go);
	mdelay(100);
	KUNIT_EXPECT_FALSE(test, completion_done(&get.done));
	KUNIT_EXPECT_FALSE(test, completion_done(&put.done));
	/*
	 * The one that is dropped may be gone already and the one that
	 * waits to be taken may be counted already.
	 */
	count = d_count(dentry);
	KUNIT_EXPECT_TRUE(test, count >= 3 && count <= 5);
	KUNIT_EXPECT_LT(test, atomic_long_read(&dentry->__d_count), 0);
	d_count_unfreeze(dentry);
	spin_unlock(&dentry->d_lock);

	wait_for_completion(&get.done);
	wait_for_completion(&put.done);
	KUNIT_EXPECT_TRUE(test, get.ret);
	KUNIT_EXPECT_EQ(test, atomic_long_read(&dentry->__d_count), 4);

	dput(dentry);
	dput(dentry);
	dput(dentry);
	dput(dentry);
}

/* What d_make_persistent() pins d_make_discardable() lets go again. */
static void dcache_test_persistent(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dentry *dentry;

	dentry = d_alloc_name(mnt->mnt_root, "pinned");
	KUNIT_ASSERT_NOT_NULL(test, dentry);
	d_make_persistent(dentry, dcache_test_new_inode(test, mnt->mnt_sb, S_IFREG | 0600));
	KUNIT_EXPECT_EQ(test, d_count(dentry), 2);
	dput(dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	dcache_test_prune(mnt->mnt_sb);
	dcache_test_prune(mnt->mnt_sb);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 1);

	dget(dentry);
	d_make_discardable(dentry);
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	KUNIT_EXPECT_FALSE(test, d_dead(dentry));
	d_drop(dentry);
	dput(dentry);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 0);

	/* and without anybody else it goes right away */
	dentry = d_alloc_name(mnt->mnt_root, "pinned2");
	KUNIT_ASSERT_NOT_NULL(test, dentry);
	d_make_persistent(dentry, dcache_test_new_inode(test, mnt->mnt_sb, S_IFREG | 0600));
	dput(dentry);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 1);
	d_make_discardable(dentry);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 0);

	/* what is still pinned at unmount goes with it */
	dentry = d_alloc_name(mnt->mnt_root, "pinned3");
	KUNIT_ASSERT_NOT_NULL(test, dentry);
	d_make_persistent(dentry, dcache_test_new_inode(test, mnt->mnt_sb, S_IFREG | 0600));
	dput(dentry);
}

/* 2^32 references and one: the count doesn't wrap and doesn't lose any. */
static void dcache_test_wrap(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	const unsigned long many = 1UL << 32;
	struct dentry *dentry;
	unsigned long i;

	if (BITS_PER_LONG < 64)
		kunit_skip(test, "needs a 64-bit count");

	dentry = dcache_test_create(test, mnt->mnt_root, "wrap", S_IFREG | 0600);
	for (i = 0; i < many; i++) {
		dget(dentry);
		if (!(i & 0xffffff))
			cond_resched();
	}
	KUNIT_EXPECT_EQ(test, d_count(dentry), many + 1);
	KUNIT_EXPECT_FALSE(test, d_dead(dentry));

	/* still a dentry that is in use */
	d_delete(dentry);
	KUNIT_EXPECT_TRUE(test, d_really_is_positive(dentry));
	shrink_dcache_parent(mnt->mnt_root);
	dcache_test_prune(mnt->mnt_sb);
	KUNIT_EXPECT_EQ(test, d_count(dentry), many + 1);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 1);

	for (i = 0; i < many; i++) {
		dput(dentry);
		if (!(i & 0xffffff))
			cond_resched();
	}
	KUNIT_EXPECT_EQ(test, d_count(dentry), 1);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 1);
	dput(dentry);
	KUNIT_EXPECT_EQ(test, atomic_read(&dcache_test_dentries), 0);
}

#define DCACHE_TEST_NAMES	4
#define DCACHE_TEST_THREADS	8

struct dcache_test_stress {
	struct vfsmount *mnt;
	struct dentry *dir;
	atomic_t stop;
	atomic_t started;
	unsigned long ops[DCACHE_TEST_THREADS];
	struct completion done[DCACHE_TEST_THREADS];
	int nr;
};

static const char * const dcache_test_names[DCACHE_TEST_NAMES] = {
	"a", "b", "c", "a-name-that-does-not-fit-into-the-dentry-itself",
};

/*
 * Create and delete a name. The inode lock of the directory stands in for
 * what serializes this in a filesystem.
 */
static void dcache_test_stress_toggle(struct dcache_test_stress *s, const char *name)
{
	struct inode *dir = d_inode(s->dir);
	struct dentry *dentry;
	struct inode *inode;

	inode_lock(dir);
	dentry = dcache_test_lookup(s->dir, name);
	if (dentry && d_really_is_positive(dentry)) {
		d_delete(dentry);
	} else {
		if (!dentry)
			dentry = d_alloc_name(s->dir, name);
		inode = dentry ? new_inode(s->dir->d_sb) : NULL;
		if (inode) {
			atomic_inc(&dcache_test_inodes);
			inode->i_ino = get_next_ino();
			inode->i_mode = S_IFREG | 0600;
			simple_inode_init_ts(inode);
			if (d_unhashed(dentry))
				d_add(dentry, inode);
			else
				d_instantiate(dentry, inode);
		}
	}
	inode_unlock(dir);
	dput(dentry);
}

static int dcache_test_stress_fn(void *data)
{
	struct dcache_test_stress *s = data;
	int me = atomic_inc_return(&s->started) - 1;
	struct rnd_state rnd;
	unsigned long ops = 0;

	prandom_seed_state(&rnd, 0x9e3779b97f4a7c15ULL * (me + 1));
	while (!atomic_read(&s->stop)) {
		const char *name = dcache_test_names[prandom_u32_state(&rnd) % DCACHE_TEST_NAMES];
		struct dentry *dentry, *parent;
		struct inode *inode;

		switch (prandom_u32_state(&rnd) % 12) {
		case 0 ... 3:
			/* ref walk */
			dentry = dcache_test_lookup(s->dir, name);
			dput(dentry);
			break;
		case 4 ... 6:
			/* what RCU walk does, without its ->d_seq check */
			dentry = NULL;
			scoped_guard(rcu) {
				struct qstr q = QSTR(name);
				unsigned int seq;

				q.hash = full_name_hash(s->dir, q.name, q.len);
				dentry = __d_lookup_rcu(s->dir, &q, &seq);
				if (dentry && !dget_not_dead(dentry))
					dentry = NULL;
			}
			if (dentry) {
				parent = dget_parent(dentry);
				dput(parent);
			}
			dput(dentry);
			break;
		case 7:
			dcache_test_stress_toggle(s, name);
			break;
		case 8:
			/* through the inode */
			dentry = dcache_test_lookup(s->dir, name);
			inode = dentry ? d_inode_rcu(dentry) : NULL;
			if (inode && igrab(inode)) {
				dput(d_find_any_alias(inode));
				d_prune_aliases(inode);
				iput(inode);
			}
			dput(dentry);
			break;
		case 9:
			dcache_test_prune(s->mnt->mnt_sb);
			break;
		case 10:
			shrink_dcache_parent(s->dir);
			break;
		case 11:
			dentry = dcache_test_lookup(s->dir, name);
			if (dentry) {
				d_invalidate(dentry);
				dput(dentry);
			}
			break;
		}
		if (!(++ops & 0x3ff))
			cond_resched();
	}
	s->ops[me] = ops;
	complete(&s->done[me]);
	return 0;
}

/*
 * A few threads look up, create, delete, invalidate and shrink the same
 * names for a while. KASAN and the unmount at the end are the judges.
 */
static void dcache_test_stress(struct kunit *test)
{
	struct vfsmount *mnt = test->priv;
	struct dcache_test_stress *s;
	unsigned long total = 0;
	int i;

	s = kunit_kzalloc(test, sizeof(*s), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, s);
	s->mnt = mnt;
	s->dir = dcache_test_create(test, mnt->mnt_root, "stress", S_IFDIR | 0700);
	for (i = 0; i < DCACHE_TEST_THREADS; i++) {
		struct task_struct *task;

		init_completion(&s->done[i]);
		task = kthread_run(dcache_test_stress_fn, s, "dcache_kunit/%d", i);
		KUNIT_ASSERT_NOT_ERR_OR_NULL(test, task);
		s->nr++;
	}
	msleep(5000);
	atomic_set(&s->stop, 1);
	for (i = 0; i < s->nr; i++) {
		wait_for_completion(&s->done[i]);
		total += s->ops[i];
	}
	kunit_info(test, "%lu operations\n", total);
	KUNIT_EXPECT_GT(test, total, 0);
	KUNIT_EXPECT_GT(test, d_count(s->dir), 0);
	dput(s->dir);
}

static struct kunit_case dcache_test_cases[] = {
	KUNIT_CASE(dcache_test_count),
	KUNIT_CASE(dcache_test_children),
	KUNIT_CASE(dcache_test_lru),
	KUNIT_CASE(dcache_test_dead),
	KUNIT_CASE(dcache_test_delete),
	KUNIT_CASE(dcache_test_freeze),
	KUNIT_CASE(dcache_test_persistent),
	KUNIT_CASE_SLOW(dcache_test_stress),
	KUNIT_CASE_ATTR(dcache_test_wrap, { .speed = KUNIT_SPEED_VERY_SLOW }),
	{}
};

static struct kunit_suite dcache_test_suite = {
	.name		= "dcache",
	.init		= dcache_test_init,
	.exit		= dcache_test_exit,
	.test_cases	= dcache_test_cases,
};

kunit_test_suite(dcache_test_suite);
