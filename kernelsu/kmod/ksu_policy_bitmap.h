/* SPDX-License-Identifier: GPL-2.0 */
/*
 * BKY-W09 kernelsu.ko - permissive_map bitmap and sidtab parsing helpers (HBN-AL10 port)
 *
 * Offset basis (hbn_boot_172.img offline disassembly demonstration):
 *   - sidtab_search_entry @ 0xffffffc01020c0d0
 *   - security_compute_av @ 0xffffffc0101a3ef4
 *   - struct ebitmap / struct ebitmap_node (CONFIG_HKIP_SELINUX_PROT=y)
 *
 * This header file only contains pure inline functions and static structure assertions, and does not introduce unexported kernel symbols and function pointer callbacks.
 * It also supports direct inclusion of kernel modules and host-side offline unit tests.
 */

#ifndef _KSU_POLICY_BITMAP_H
#define _KSU_POLICY_BITMAP_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
typedef u8 ksps_u8_t;
typedef u32 ksps_u32_t;
typedef u64 ksps_u64_t;
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t ksps_u8_t;
typedef uint32_t ksps_u32_t;
typedef uint64_t ksps_u64_t;
#ifndef BITS_PER_LONG
#define BITS_PER_LONG 64U
#endif
#endif

/*
 * Consistent with security/selinux/ss/ebitmap.h layout (5.10 + CONFIG_HKIP_SELINUX_PROT=y):
 *   struct ebitmap_node { struct ebitmap_node *next; unsigned long maps[6]; u32 startbit; };  // 64B
 *   struct ebitmap      { struct ebitmap_node *node; u32 highbit; bool protectable; };        // 16B
 */
#define KSPS_NODE_UNITS		6U
#define KSPS_NODE_BITS		(KSPS_NODE_UNITS * 64U)	/* 384 */
#define KSPS_NODES		16U			/* 16 * 384 = 6144 bits */
#define KSPS_BITS		(KSPS_NODES * KSPS_NODE_BITS)

#define KSPS_MAX_PERM_DOMAINS	16U
#define KSPS_PERM_DOMAIN_LEN	64U

/* Real machine sidtab layout and tree parameters (disassembly sidtab_search_entry @ 0xffffffc01020c0d0 demonstration) */
#define KSPS_SIDTAB_ROOTS_OFF		0x00UL
#define KSPS_SIDTAB_COUNT_OFF		0x20UL
#define KSPS_SIDTAB_ISIDS_OFF		0x80UL
#define KSPS_SECINITSID_NUM		27U	/* 0x1b, regular SID from 28 (0x1c) */
#define KSPS_ISID_ENTRY_SIZE		0x70UL	/* 112B: u32 set @ +0x00, entry @ +0x08 */
#define KSPS_ISID_ENTRY_OFF		0x08UL
#define KSPS_SIDTAB_ENTRY_SIZE		0x68UL	/* 104B */
#define KSPS_SIDTAB_LEAF_ENTRIES	39U	/* 0x27 = 4096 / 104 */
#define KSPS_SIDTAB_INNER_SHIFT		9U	/* 512 items per level */
#define KSPS_SIDTAB_INNER_MASK		0x1ffU
#define KSPS_SIDTAB_MAX_LEVEL		3U
#define KSPS_ENTRY_SID_OFF		0x00UL
#define KSPS_ENTRY_TYPE_OFF		0x10UL	/* context @ +0x08, type @ +0x08 */
#define KSPS_ENTRY_LEN_OFF		0x14UL	/* context.len: must be 0 to be a mapped context */

struct ksps_ebitmap_node {
	void *next;
	unsigned long maps[KSPS_NODE_UNITS];
	ksps_u32_t startbit;
};

struct ksps_ebitmap {
	struct ksps_ebitmap_node *node;
	ksps_u32_t highbit;
#if defined(CONFIG_HKIP_SELINUX_PROT) || !defined(__KERNEL__)
	ksps_u8_t protectable;
#endif
};

#ifdef __KERNEL__
static_assert(sizeof(struct ksps_ebitmap_node) == 64, "ebitmap_node size does not match");
static_assert(offsetof(struct ksps_ebitmap_node, maps) == 8, "ebitmap_node.maps offset does not match");
static_assert(offsetof(struct ksps_ebitmap_node, startbit) == 56, "ebitmap_node.startbit offset does not match");
static_assert(sizeof(struct ksps_ebitmap) == 16, "ebitmap size does not match");
static_assert(offsetof(struct ksps_ebitmap, highbit) == 8, "ebitmap.highbit offset does not match");
#ifdef CONFIG_HKIP_SELINUX_PROT
static_assert(offsetof(struct ksps_ebitmap, protectable) == 12, "ebitmap.protectable offset does not match");
#endif
#endif

static inline bool ksps_ptr_is_valid(const void *p)
{
#ifdef __KERNEL__
	unsigned long v = (unsigned long)p;

	return v >= 0xffffff8000000000UL && v != ~0UL;
#else
	return p != NULL;
#endif
}

/**
 * ksps_sidtab_lookup_type - Query the SELinux type number corresponding to the specified SID from the real machine sidtab tree/initial table
 * @sidtab: struct sidtab read-only base address
 * @sid: SECID to be queried (>= 1)
 * @out_type: Output the parsed type number (1..KSPS_BITS-1)
 *
 * Returns 0 for success; negative numbers are error codes (-EINVAL / -ENOENT / -ERANGE).
 */
static inline int ksps_sidtab_lookup_type(const void *sidtab,
					  ksps_u32_t sid,
					  ksps_u32_t *out_type)
{
	const ksps_u8_t *entry = NULL;
	ksps_u32_t len_field;
	ksps_u32_t type_val;

	if (!out_type || sid == 0U || !ksps_ptr_is_valid(sidtab))
		return -EINVAL;

	if (sid <= KSPS_SECINITSID_NUM) {
		const ksps_u8_t *isid_base =
			(const ksps_u8_t *)sidtab + KSPS_SIDTAB_ISIDS_OFF +
			(size_t)(sid - 1U) * KSPS_ISID_ENTRY_SIZE;
		ksps_u32_t is_set = *(const ksps_u32_t *)isid_base;

		if (is_set == 0U)
			return -ENOENT;
		entry = isid_base + KSPS_ISID_ENTRY_OFF;
	} else {
		ksps_u32_t index = sid - (KSPS_SECINITSID_NUM + 1U);
		ksps_u32_t count =
			*(const ksps_u32_t *)((const ksps_u8_t *)sidtab +
					      KSPS_SIDTAB_COUNT_OFF);
		ksps_u32_t leaf_idx;
		ksps_u32_t leaf_off;
		ksps_u32_t level = 0U;
		ksps_u64_t cap = KSPS_SIDTAB_LEAF_ENTRIES;
		const void *node;
		ksps_u32_t cur_lvl;

		if (index >= count)
			return -ENOENT;

		leaf_idx = index / KSPS_SIDTAB_LEAF_ENTRIES;
		leaf_off = index % KSPS_SIDTAB_LEAF_ENTRIES;

		while (level < KSPS_SIDTAB_MAX_LEVEL && (ksps_u64_t)index >= cap) {
			cap <<= KSPS_SIDTAB_INNER_SHIFT;
			level++;
		}

		node = ((void *const *)((const ksps_u8_t *)sidtab +
					KSPS_SIDTAB_ROOTS_OFF))[level];
		if (!ksps_ptr_is_valid(node))
			return -ENOENT;

		for (cur_lvl = level; cur_lvl > 0U; cur_lvl--) {
			ksps_u32_t shift = (cur_lvl - 1U) * KSPS_SIDTAB_INNER_SHIFT;
			ksps_u32_t slot = (leaf_idx >> shift) & KSPS_SIDTAB_INNER_MASK;

			node = ((void *const *)node)[slot];
			if (!ksps_ptr_is_valid(node))
				return -ENOENT;
		}

		entry = (const ksps_u8_t *)node +
			(size_t)leaf_off * KSPS_SIDTAB_ENTRY_SIZE;
	}

	/* context.len != 0 represents a placeholder entry that does not map to a valid type string */
	len_field = *(const ksps_u32_t *)(entry + KSPS_ENTRY_LEN_OFF);
	if (len_field != 0U)
		return -EINVAL;

	type_val = *(const ksps_u32_t *)(entry + KSPS_ENTRY_TYPE_OFF);
	if (type_val == 0U || type_val >= KSPS_BITS)
		return -ERANGE;

	*out_type = type_val;
	return 0;
}

static inline bool ksps_is_space_char(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/**
 * ksps_parse_domain_list - Parse a comma separated list of security contexts and remove duplicates
 * @csv: comma separated input string (such as "u:r:init:s0, u:r:zygote:s0")
 * @out_domains: Output domain two-dimensional array, each slot size is KSPS_PERM_DOMAIN_LEN
 * @max_domains: the maximum capacity of the output array
 *
 * Returns the number of effective deduplication domains obtained by parsing.
 */
static inline ksps_u32_t
ksps_parse_domain_list(const char *csv,
		       char out_domains[][KSPS_PERM_DOMAIN_LEN],
		       ksps_u32_t max_domains)
{
	const char *p;
	ksps_u32_t count = 0U;

	if (!csv || !out_domains || max_domains == 0U)
		return 0U;

	p = csv;
	while (*p != '\0' && count < max_domains) {
		const char *seg_start;
		const char *seg_end;
		size_t len;
		char tok[KSPS_PERM_DOMAIN_LEN];
		ksps_u32_t i;
		bool dup = false;

		while (*p == ',' || ksps_is_space_char(*p))
			p++;
		if (*p == '\0')
			break;

		seg_start = p;
		while (*p != '\0' && *p != ',')
			p++;
		seg_end = p;

		while (seg_end > seg_start && ksps_is_space_char(seg_end[-1]))
			seg_end--;

		len = (size_t)(seg_end - seg_start);
		if (len == 0U || len >= KSPS_PERM_DOMAIN_LEN)
			continue;

		memcpy(tok, seg_start, len);
		tok[len] = '\0';

		for (i = 0U; i < count; i++) {
			if (strcmp(out_domains[i], tok) == 0) {
				dup = true;
				break;
			}
		}
		if (dup)
			continue;

		memcpy(out_domains[count], tok, len + 1U);
		count++;
	}

	return count;
}

/**
 * ksps_fill_ebitmap_for_types - Initializes a 16-node linked list to a bitmap with only the specified type number set
 */
static inline void
ksps_fill_ebitmap_for_types(struct ksps_ebitmap_node *nodes,
			    ksps_u32_t max_nodes,
			    const ksps_u32_t *types,
			    ksps_u32_t type_cnt,
			    ksps_u32_t *out_highbit)
{
	ksps_u32_t i;

	if (!nodes || max_nodes == 0U) {
		if (out_highbit)
			*out_highbit = 0U;
		return;
	}

	memset(nodes, 0, sizeof(*nodes) * max_nodes);
	for (i = 0U; i < max_nodes; i++) {
		nodes[i].startbit = i * KSPS_NODE_BITS;
		nodes[i].next = (i + 1U < max_nodes) ? &nodes[i + 1U] : NULL;
	}

	if (types) {
		for (i = 0U; i < type_cnt; i++) {
			ksps_u32_t t = types[i];
			ksps_u32_t node_idx;
			ksps_u32_t rel;

			if (t == 0U || t >= max_nodes * KSPS_NODE_BITS)
				continue;
			node_idx = t / KSPS_NODE_BITS;
			rel = t % KSPS_NODE_BITS;
			nodes[node_idx].maps[rel / 64U] |= (1UL << (rel % 64U));
		}
	}

	if (out_highbit)
		*out_highbit = max_nodes * KSPS_NODE_BITS;
}

/**
 * ksps_fill_ebitmap_all - Initialize a 16-node linked list to an all-1s relaxed bitmap
 */
static inline void
ksps_fill_ebitmap_all(struct ksps_ebitmap_node *nodes,
		      ksps_u32_t max_nodes,
		      ksps_u32_t *out_highbit)
{
	ksps_u32_t i;
	ksps_u32_t j;

	if (!nodes || max_nodes == 0U) {
		if (out_highbit)
			*out_highbit = 0U;
		return;
	}

	for (i = 0U; i < max_nodes; i++) {
		for (j = 0U; j < KSPS_NODE_UNITS; j++)
			nodes[i].maps[j] = ~0UL;
		nodes[i].startbit = i * KSPS_NODE_BITS;
		nodes[i].next = (i + 1U < max_nodes) ? &nodes[i + 1U] : NULL;
	}

	if (out_highbit)
		*out_highbit = max_nodes * KSPS_NODE_BITS;
}

/**
 * ksps_ebitmap_test_bit - Check whether the bit is set according to the exact same logic as security_compute_av on the real machine
 */
static inline bool ksps_ebitmap_test_bit(const struct ksps_ebitmap *bm,
					 ksps_u32_t bit)
{
	const struct ksps_ebitmap_node *n;

	if (!bm || bm->highbit < bit)
		return false;

	n = bm->node;
	while (n) {
		if (bit < n->startbit)
			return false;
		if (bit < n->startbit + KSPS_NODE_BITS) {
			ksps_u32_t rel = bit - n->startbit;
			unsigned long word = n->maps[rel / 64U];

			return ((word >> (rel % 64U)) & 1UL) != 0UL;
		}
		n = (const struct ksps_ebitmap_node *)n->next;
	}
	return false;
}

#endif /* _KSU_POLICY_BITMAP_H */
