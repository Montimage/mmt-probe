/*
 * stix_format.c
 *
 * Build a STIX 2.1 bundle from an mmt-security alert: the rule and its
 * execution trace (array of messages), as given to the mmt-security callback.
 * Nothing is parsed back from the CSV / JSON report.
 *
 * The extraction rules and the custom extensions used here are documented in
 * docs/data-format.md ("STIX 2.1 alternative output").
 */

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <arpa/inet.h>
#include <uuid/uuid.h>

#include <types_defs.h>   /* MMT-DPI data types: MMT_DATA_IP_ADDR, ... */

#include "stix_format.h"
#include "../../lib/log.h"

#define UUID_STR_LEN_NULL 37   /* 36 hex/dash chars + NUL */
#define ADDR_STR_MAX      64   /* fits IPv4, IPv6 and MAC textual forms */
#define RULE_ID_MAX       32
#define MAX_ADDRS         16   /* max distinct address SCOs per bundle */
#define MAX_PRIORITY_RANGES 256 /* max rule ranges in security.stix-priority */

/* STIX 2.1 namespace for deterministic SCO identifiers (spec section 2.9). */
static const uuid_t STIX_SCO_NAMESPACE = {
	0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c,
	0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7
};

/* ---------------------------------------------------------------------------
 * Small output buffer helper: appends, remembers overflow.
 * ------------------------------------------------------------------------- */
typedef struct {
	char  *buf;
	size_t size;
	size_t len;
	int    overflow;
} sbuf_t;

static void sb_printf(sbuf_t *sb, const char *fmt, ...) {
	if (sb->overflow)
		return;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(sb->buf + sb->len, sb->size - sb->len, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= sb->size - sb->len) {
		sb->overflow = 1;
		return;
	}
	sb->len += (size_t)n;
}

/* Append @len bytes of @s as the content of a JSON string (no quotes). */
static void sb_json_escape(sbuf_t *sb, const char *s, size_t len) {
	for (size_t i = 0; i < len && !sb->overflow; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"':  sb_printf(sb, "\\\""); break;
		case '\\': sb_printf(sb, "\\\\"); break;
		case '\n': sb_printf(sb, "\\n");  break;
		case '\r': sb_printf(sb, "\\r");  break;
		case '\t': sb_printf(sb, "\\t");  break;
		default:
			if (c < 0x20)
				sb_printf(sb, "\\u%04x", c);
			else
				sb_printf(sb, "%c", c);
		}
	}
}

/* ---------------------------------------------------------------------------
 * Identifiers and timestamps
 * ------------------------------------------------------------------------- */
/*
 * Deterministic ids of the bundle and its SDOs (identity, observed-data,
 * x-attack-type). An alert namespace is first derived from the STIX
 * namespace and the alert key
 *     mmt-probe|<probe id>|<seconds>.<6-digit microseconds>|<rule id>|<events>
 * where <events> is, for each event of the trace in order,
 *     <event index>:<seconds>.<6-digit microseconds>:<packet counter>;
 * then each id is SHA-1(alert namespace, "<object type>") as for a UUIDv5,
 * with the version field set to 4. The same alert (same probe, time, rule
 * and packets) always gets the same ids, and the objects of one bundle get
 * distinct ids.
 *
 * Why version 4: STIX 2.1 recommends UUIDv4 for SDOs and bundles (validator
 * warning 103 otherwise), and stix2-validator 3.2.0 rejects any other version
 * on custom objects such as x-attack-type (error). SHA-1 output is
 * pseudo-random, which is what RFC 4122 asks of the version 4 bits.
 * Returns 0 if memory for the key cannot be allocated.
 */
static int alert_namespace(uint32_t probe_id, const struct timeval *ts,
                           uint32_t rule_id, const mmt_array_t *trace,
                           uuid_t ns_out) {
	/* "<index>:<sec>.<usec>:<counter>;" is at most 20+1+20+1+6+1+20+1 bytes */
	enum { EVENT_KEY_MAX = 72 };
	size_t events = trace ? trace->elements_count : 0;
	size_t size = 96 + events * EVENT_KEY_MAX;
	char *key = malloc(size);
	if (!key)
		return 0;
	int n = snprintf(key, size, "mmt-probe|%" PRIu32 "|%ld.%06ld|%" PRIu32 "|",
	                 probe_id, (long)ts->tv_sec, (long)ts->tv_usec, rule_id);
	size_t len = (n > 0) ? (size_t)n : 0;
	for (size_t i = 0; i < events && len < size; i++) {
		const message_t *msg = trace->data[i];
		if (msg == NULL)
			continue;
		struct timeval t;
		mmt_sec_decode_timeval(msg->timestamp, &t);
		n = snprintf(key + len, size - len, "%zu:%ld.%06ld:%" PRIu64 ";",
		             i, (long)t.tv_sec, (long)t.tv_usec, msg->counter);
		if (n > 0)
			len += (size_t)n;
	}
	if (len >= size)
		len = size - 1;
	uuid_generate_sha1(ns_out, STIX_SCO_NAMESPACE, key, len);
	free(key);
	return 1;
}

/*
 * Namespace of the probe's identity: UUIDv5(STIX namespace,
 * "mmt-probe|<probe id>|<input source>"). The identity id is then
 * generate_object_uuid(probe namespace, "identity"): one identity per probe
 * id and input source, the same in every bundle and every run on that input.
 * Every property of the identity derives from these two values, so one
 * identity id always has the same content.
 * Returns 0 if memory for the name cannot be allocated.
 */
static int probe_namespace(uint32_t probe_id, const char *input_src,
                           uuid_t ns_out) {
	char prefix[32];
	int n = snprintf(prefix, sizeof(prefix), "mmt-probe|%u|", probe_id);
	if (n < 0 || (size_t)n >= sizeof(prefix))
		return 0;
	size_t src_len = input_src ? strlen(input_src) : 0;
	char *name = malloc((size_t)n + src_len + 1);
	if (!name)
		return 0;
	memcpy(name, prefix, (size_t)n);
	if (src_len)
		memcpy(name + n, input_src, src_len);
	uuid_generate_sha1(ns_out, STIX_SCO_NAMESPACE, name, (size_t)n + src_len);
	free(name);
	return 1;
}

/* created / modified of the identity: a constant, so that the identity
 * object is identical in every bundle of a probe on one input (STIX: same
 * id and same modified = same object version). */
#define IDENTITY_TIMESTAMP "1970-01-01T00:00:00.000Z"

static void generate_object_uuid(const uuid_t alert_ns, const char *type,
                                 char out[UUID_STR_LEN_NULL]) {
	uuid_t uuid;
	uuid_generate_sha1(uuid, alert_ns, type, strlen(type));
	uuid[6] = (uuid[6] & 0x0f) | 0x40;  /* version 4; variant stays RFC 4122 */
	uuid_unparse_lower(uuid, out);
}

/*
 * Deterministic UUIDv5 for an address SCO, as STIX 2.1 recommends: SHA-1 over
 * the STIX namespace and the canonical JSON of the ID contributing
 * properties, which is {"value":"<addr>"} for ipv4-addr, ipv6-addr and
 * mac-addr. @value contains no character that needs JSON escaping
 * (it has been validated as an IP or normalized as a MAC).
 */
static void generate_sco_uuid(const char *value, char out[UUID_STR_LEN_NULL]) {
	char name[ADDR_STR_MAX + 16];
	int n = snprintf(name, sizeof(name), "{\"value\":\"%s\"}", value);
	uuid_t uuid;
	uuid_generate_sha1(uuid, STIX_SCO_NAMESPACE, name, (size_t)n);
	uuid_unparse_lower(uuid, out);
}

/* RFC 3339 UTC timestamp with millisecond (@usec = 0) or microsecond
 * (@usec = 1) precision. */
static void format_timeval_iso8601(const struct timeval *ts, int usec,
                                   char *buf, size_t buf_size) {
	struct tm tm;
	gmtime_r(&ts->tv_sec, &tm);
	size_t n = strftime(buf, buf_size, "%Y-%m-%dT%H:%M:%S", &tm);
	if (n < buf_size) {
		if (usec)
			snprintf(buf + n, buf_size - n, ".%06ldZ", (long)ts->tv_usec);
		else
			snprintf(buf + n, buf_size - n, ".%03ldZ",
			         (long)(ts->tv_usec / 1000));
	}
}

/* ---------------------------------------------------------------------------
 * Priority: default from the rule type, overridden per rule id by
 * security.stix-priority = "(<priority>:<rule ids>)(<priority>:<rule ids>)..."
 * ------------------------------------------------------------------------- */
static const char *const PRIORITY_NAMES[] = { "critical", "high", "medium", "low" };
#define NB_PRIORITIES (sizeof(PRIORITY_NAMES) / sizeof(PRIORITY_NAMES[0]))

typedef struct {
	uint32_t first, last;   /* inclusive rule id range */
	const char *priority;   /* one of PRIORITY_NAMES */
} priority_range_t;

/* Written once at start-up by stix_format_set_priority(), read-only after. */
static priority_range_t priority_ranges[MAX_PRIORITY_RANGES];
static size_t priority_ranges_count = 0;

static const char *skip_spaces(const char *p) {
	while (*p && isspace((unsigned char)*p))
		p++;
	return p;
}

static int parse_rule_id(const char **pp, uint32_t *out) {
	const char *p = *pp;
	if (!isdigit((unsigned char)*p))
		return 0;
	char *end;
	errno = 0;
	unsigned long v = strtoul(p, &end, 10);
	if (errno == ERANGE || v > UINT32_MAX)
		return 0;
	*out = (uint32_t)v;
	*pp = end;
	return 1;
}

int stix_format_set_priority(const char *spec) {
	priority_ranges_count = 0;
	if (spec == NULL)
		return 1;
	const char *p = skip_spaces(spec);
	while (*p) {
		if (*p != '(')
			goto error;
		p = skip_spaces(p + 1);
		const char *word = p;
		while (isalpha((unsigned char)*p))
			p++;
		size_t wlen = (size_t)(p - word);
		const char *prio = NULL;
		for (size_t i = 0; i < NB_PRIORITIES; i++)
			if (wlen == strlen(PRIORITY_NAMES[i]) &&
			    strncasecmp(word, PRIORITY_NAMES[i], wlen) == 0)
				prio = PRIORITY_NAMES[i];
		if (!prio)
			goto error;
		p = skip_spaces(p);
		if (*p != ':')
			goto error;
		do {
			p = skip_spaces(p + 1);
			uint32_t first, last;
			if (!parse_rule_id(&p, &first))
				goto error;
			last = first;
			p = skip_spaces(p);
			if (*p == '-') {
				p = skip_spaces(p + 1);
				if (!parse_rule_id(&p, &last) || last < first)
					goto error;
				p = skip_spaces(p);
			}
			if (priority_ranges_count >= MAX_PRIORITY_RANGES)
				goto error;
			priority_ranges[priority_ranges_count++] =
				(priority_range_t){ first, last, prio };
		} while (*p == ',');
		if (*p != ')')
			goto error;
		p = skip_spaces(p + 1);
	}
	return 1;

error:
	log_write(LOG_ERR, "Invalid security.stix-priority \"%s\" near \"%s\": "
	          "expected (<critical|high|medium|low>:<rule id or range>,...)...",
	          spec, p);
	priority_ranges_count = 0;
	return 0;
}

/* Priority of an alert: the first group of security.stix-priority that lists
 * the rule, otherwise the default of the rule type. */
static const char *alert_priority(uint32_t rule_id, const char *rule_type) {
	for (size_t i = 0; i < priority_ranges_count; i++)
		if (rule_id >= priority_ranges[i].first && rule_id <= priority_ranges[i].last)
			return priority_ranges[i].priority;

	if (strcmp(rule_type, "attack") == 0)
		return "high";
	if (strcmp(rule_type, "test") == 0)
		return "low";
	return "medium";   /* evasion, security, and any other type */
}

/* ---------------------------------------------------------------------------
 * Address SCOs
 * ------------------------------------------------------------------------- */
typedef struct {
	const char *type;              /* "ipv4-addr", "ipv6-addr", "mac-addr" */
	char value[ADDR_STR_MAX];
	char uuid[UUID_STR_LEN_NULL];
} stix_addr_t;

typedef struct {
	stix_addr_t items[MAX_ADDRS];
	int count;
} addr_list_t;

static void addr_add(addr_list_t *l, const char *type, const char *value) {
	for (int i = 0; i < l->count; i++)
		if (strcmp(l->items[i].type, type) == 0 &&
		    strcmp(l->items[i].value, value) == 0)
			return;  /* already present: one object per distinct address */
	if (l->count >= MAX_ADDRS)
		return;
	stix_addr_t *a = &l->items[l->count++];
	a->type = type;
	snprintf(a->value, sizeof(a->value), "%s", value);
	generate_sco_uuid(a->value, a->uuid);
}

/*
 * Add an IP address. The text must parse as IPv4 (-> ipv4-addr) or IPv6
 * (-> ipv6-addr, in canonical form); anything else, including an empty
 * string, is ignored so that no SCO carries an invalid value.
 * Returns 1 if @value is a valid IP address (whether or not it was added),
 * 0 otherwise.
 */
static int addr_add_ip(addr_list_t *l, const char *value, int skip_unspecified) {
	struct in_addr v4;
	struct in6_addr v6;
	char canon[INET6_ADDRSTRLEN];
	if (inet_pton(AF_INET, value, &v4) == 1) {
		if (!(skip_unspecified && v4.s_addr == 0))
			addr_add(l, "ipv4-addr", value);
		return 1;
	} else if (inet_pton(AF_INET6, value, &v6) == 1 &&
	           inet_ntop(AF_INET6, &v6, canon, sizeof(canon)) != NULL) {
		if (!(skip_unspecified && IN6_IS_ADDR_UNSPECIFIED(&v6)))
			addr_add(l, "ipv6-addr", canon);
		return 1;
	}
	return 0;
}

/*
 * Add a MAC address, normalized to the STIX form (lowercase, colon-separated,
 * leading zeros). Broadcast and all-zero addresses carry no attribution and
 * are ignored, as is anything that is not a MAC-48 address.
 */
static void addr_add_mac(addr_list_t *l, const char *value) {
	unsigned int b[6];
	char sep[5];
	if (sscanf(value, "%2x%c%2x%c%2x%c%2x%c%2x%c%2x",
	           &b[0], &sep[0], &b[1], &sep[1], &b[2], &sep[2],
	           &b[3], &sep[3], &b[4], &sep[4], &b[5]) != 11
	    || strlen(value) != 17)
		return;
	int all_ff = 1, all_00 = 1;
	for (int i = 0; i < 5; i++)
		if (sep[i] != ':' && sep[i] != '-')
			return;
	for (int i = 0; i < 6; i++) {
		if (b[i] != 0xff) all_ff = 0;
		if (b[i] != 0x00) all_00 = 0;
	}
	if (all_ff || all_00)
		return;
	char mac[18];
	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
	         b[0], b[1], b[2], b[3], b[4], b[5]);
	addr_add(l, "mac-addr", mac);
}

/* ---------------------------------------------------------------------------
 * Execution trace
 *
 * trace->data[i] is the message (message_t) that validated event i of the
 * rule, or NULL. A message carries the attributes of every loaded rule; the
 * ones that belong to the alert are those that event i of the rule uses,
 * i.e. rule->proto_atts_events[i]. This is the selection made by
 * mmt_convert_execution_trace_to_json_string() for the CSV / JSON reports.
 * ------------------------------------------------------------------------- */

/* The attribute of event @index of @rule that @me carries, or NULL. */
static const proto_attribute_t *event_attribute(const rule_info_t *rule, size_t index,
                                                const message_element_t *me) {
	if (rule->proto_atts_events == NULL || index > rule->events_count)
		return NULL;
	const mmt_array_t *atts = &rule->proto_atts_events[index];
	for (size_t j = 0; j < atts->elements_count; j++) {
		const proto_attribute_t *pa = atts->data[j];
		if (pa && pa->proto_id == me->proto_id && pa->att_id == me->att_id)
			return pa;
	}
	return NULL;
}

/* Called for each attribute of the alert, in trace order. Returns non-zero
 * to stop the walk. */
typedef int (*attribute_cb_t)(const proto_attribute_t *pa,
                              const message_element_t *me, void *arg);

static void for_each_attribute(const rule_info_t *rule, const mmt_array_t *trace,
                               attribute_cb_t cb, void *arg) {
	if (trace == NULL)
		return;
	for (size_t i = 0; i < trace->elements_count; i++) {
		const message_t *msg = trace->data[i];
		if (msg == NULL)
			continue;
		for (size_t k = 0; k < msg->elements_count; k++) {
			const message_element_t *me = &msg->elements[k];
			if (me->data == NULL)
				continue;
			const proto_attribute_t *pa = event_attribute(rule, i, me);
			if (pa && cb(pa, me, arg))
				return;
		}
	}
}

/* Role of an attribute in the alert. */
enum addr_role {
	ROLE_OTHER,
	ROLE_SRC_IP,      /* ip.src, ipv6.src */
	ROLE_DST_IP,      /* ip.dst, ipv6.dst */
	ROLE_SRC_IP_APP,  /* <proto>.src_ip of an application protocol, e.g. ocpp_data.src_ip */
	ROLE_DST_IP_APP,  /* <proto>.dst_ip, e.g. cicflow_data.Dst_IP */
};

static enum addr_role attribute_role(const proto_attribute_t *pa) {
	if (pa->proto && pa->att) {
		int is_ip = strcmp(pa->proto, "ip") == 0 || strcmp(pa->proto, "ipv6") == 0;
		if (is_ip && strcmp(pa->att, "src") == 0) return ROLE_SRC_IP;
		if (is_ip && strcmp(pa->att, "dst") == 0) return ROLE_DST_IP;
	}
	if (pa->att) {
		if (strcasecmp(pa->att, "src_ip") == 0) return ROLE_SRC_IP_APP;
		if (strcasecmp(pa->att, "dst_ip") == 0) return ROLE_DST_IP_APP;
	}
	return ROLE_OTHER;
}

enum addr_kind { ADDR_NONE, ADDR_IP, ADDR_MAC };

/*
 * Text form of the address carried by @me, from the MMT-DPI type of the
 * attribute: 4 bytes for an IPv4 address, 16 for IPv6, 6 for a MAC. A string
 * attribute is taken as an IP address only when its name says so
 * (`src_ip` / `dst_ip`); it is validated later by addr_add_ip().
 */
static enum addr_kind attribute_address(const proto_attribute_t *pa,
                                        const message_element_t *me,
                                        char *out, size_t out_size) {
	const uint8_t *b = me->data;
	switch (pa->dpi_type) {
	case MMT_DATA_IP_ADDR:
		return inet_ntop(AF_INET, b, out, out_size) ? ADDR_IP : ADDR_NONE;
	case MMT_DATA_IP6_ADDR:
		return inet_ntop(AF_INET6, b, out, out_size) ? ADDR_IP : ADDR_NONE;
	case MMT_DATA_MAC_ADDR:
		snprintf(out, out_size, "%02x:%02x:%02x:%02x:%02x:%02x",
		         b[0], b[1], b[2], b[3], b[4], b[5]);
		return ADDR_MAC;
	default:
		break;
	}
	if (me->data_type == MMT_SEC_MSG_DATA_TYPE_STRING) {
		enum addr_role r = attribute_role(pa);
		if (r == ROLE_SRC_IP_APP || r == ROLE_DST_IP_APP) {
			size_t n = strnlen((const char *)b, out_size - 1);
			memcpy(out, b, n);
			out[n] = '\0';
			return ADDR_IP;
		}
	}
	return ADDR_NONE;
}

/* Find the first IP address of a given role and add it. */
typedef struct {
	addr_list_t   *addrs;
	enum addr_role role;
	int            found;
} find_role_t;

static int add_first_of_role(const proto_attribute_t *pa,
                             const message_element_t *me, void *arg) {
	find_role_t *f = arg;
	char value[ADDR_STR_MAX];
	if (attribute_role(pa) != f->role ||
	    attribute_address(pa, me, value, sizeof(value)) != ADDR_IP)
		return 0;
	/* a valid address ends the search, even if it is already listed
	 * (destination equal to the source) */
	f->found = addr_add_ip(f->addrs, value, 0);
	return f->found;
}

/* Add every address of the trace (unspecified IPs, broadcast and all-zero
 * MACs excluded). */
static int add_any_address(const proto_attribute_t *pa,
                           const message_element_t *me, void *arg) {
	addr_list_t *addrs = arg;
	char value[ADDR_STR_MAX];
	switch (attribute_address(pa, me, value, sizeof(value))) {
	case ADDR_IP:  addr_add_ip(addrs, value, 1); break;
	case ADDR_MAC: addr_add_mac(addrs, value);   break;
	default: break;
	}
	return addrs->count >= MAX_ADDRS;
}

/*
 * Address SCOs of the alert, one per distinct address: the source IP, the
 * destination IP, then every other address of the trace in trace order
 * (ARP, Ethernet, IPs of later events, ...).
 * The source IP is the first ip.src / ipv6.src of the trace or, if there is
 * none, the first <proto>.src_ip string; likewise for the destination.
 */
static void collect_addresses(const rule_info_t *rule, const mmt_array_t *trace,
                              addr_list_t *addrs) {
	static const enum addr_role ORDER[2][2] = {
		{ ROLE_SRC_IP, ROLE_SRC_IP_APP },
		{ ROLE_DST_IP, ROLE_DST_IP_APP },
	};
	for (int d = 0; d < 2; d++)
		for (int r = 0; r < 2; r++) {
			find_role_t f = { .addrs = addrs, .role = ORDER[d][r], .found = 0 };
			for_each_attribute(rule, trace, add_first_of_role, &f);
			if (f.found)
				break;
		}
	for_each_attribute(rule, trace, add_any_address, addrs);
}

/* ---------------------------------------------------------------------------
 * Bundle
 * ------------------------------------------------------------------------- */
static void sb_json_string(sbuf_t *sb, const char *s) {
	if (s)
		sb_json_escape(sb, s, strlen(s));
}

int construct_alert_stix_format(const rule_info_t *rule,
                                const char *verdict,
                                const char *description,
                                const mmt_array_t *trace,
                                const struct timeval *ts,
                                uint32_t probe_id,
                                const char *input_src,
                                char *out, size_t out_size) {
	if (!rule || !ts || !out || out_size == 0)
		return 0;

	char rule_id[RULE_ID_MAX];
	snprintf(rule_id, sizeof(rule_id), "%" PRIu32, rule->id);
	const char *rule_type = rule->type_string ? rule->type_string : "";
	const char *priority  = alert_priority(rule->id, rule_type);
	if (!verdict)
		verdict = "";
	if (!description)
		description = "";

	/* Address SCOs: source IP, destination IP, then the other addresses in
	 * trace order, one object per distinct address. */
	addr_list_t addrs = { .count = 0 };
	collect_addresses(rule, trace, &addrs);

	char bundle_uuid[UUID_STR_LEN_NULL];
	char identity_uuid[UUID_STR_LEN_NULL];
	char observed_uuid[UUID_STR_LEN_NULL];
	char attack_uuid[UUID_STR_LEN_NULL];
	uuid_t alert_ns, probe_ns;
	if (!alert_namespace(probe_id, ts, rule->id, trace, alert_ns) ||
	    !probe_namespace(probe_id, input_src, probe_ns))
		return 0;
	generate_object_uuid(alert_ns, "bundle",        bundle_uuid);
	generate_object_uuid(probe_ns, "identity",      identity_uuid);
	generate_object_uuid(alert_ns, "observed-data", observed_uuid);
	generate_object_uuid(alert_ns, "x-attack-type", attack_uuid);

	/* created / modified: millisecond precision (STIX 2.1 section 3.2);
	 * first_observed / last_observed: microsecond precision. */
	char timestamp[40], observed_ts[40];
	format_timeval_iso8601(ts, 0, timestamp, sizeof(timestamp));
	format_timeval_iso8601(ts, 1, observed_ts, sizeof(observed_ts));

	sbuf_t sb = { .buf = out, .size = out_size, .len = 0, .overflow = 0 };

	sb_printf(&sb,
		"{\"type\":\"bundle\","
		"\"id\":\"bundle--%s\","
		"\"objects\":[", bundle_uuid);

	/* identity: the probe that raised the alert */
	sb_printf(&sb,
		"{\"type\":\"identity\","
		"\"spec_version\":\"2.1\","
		"\"id\":\"identity--%s\","
		"\"created\":\"%s\","
		"\"modified\":\"%s\","
		"\"name\":\"MMT-Probe %" PRIu32 "\","
		"\"identity_class\":\"system\","
		"\"extensions\":{"
		"\"x-probe-id-ext\":{"
		"\"extension_type\":\"property-extension\","
		"\"probe-id\":%" PRIu32 ","
		"\"input-source\":\"",
		identity_uuid, IDENTITY_TIMESTAMP, IDENTITY_TIMESTAMP, probe_id, probe_id);
	sb_json_string(&sb, input_src);
	sb_printf(&sb, "\"}}},");

	/* observed-data */
	sb_printf(&sb,
		"{\"type\":\"observed-data\","
		"\"spec_version\":\"2.1\","
		"\"id\":\"observed-data--%s\","
		"\"created\":\"%s\","
		"\"modified\":\"%s\","
		"\"first_observed\":\"%s\","
		"\"last_observed\":\"%s\","
		"\"number_observed\":1,"
		"\"object_refs\":[",
		observed_uuid, timestamp, timestamp, observed_ts, observed_ts);
	for (int i = 0; i < addrs.count; i++)
		sb_printf(&sb, "\"%s--%s\",", addrs.items[i].type, addrs.items[i].uuid);
	sb_printf(&sb,
		"\"x-attack-type--%s\"],"
		"\"created_by_ref\":\"identity--%s\","
		"\"extensions\":{"
		"\"x-observed-data-ext\":{"
		"\"extension_type\":\"property-extension\","
		"\"description\":\"",
		attack_uuid, identity_uuid);
	sb_json_string(&sb, description);
	sb_printf(&sb, "\"}}},");

	/* address SCOs */
	for (int i = 0; i < addrs.count; i++)
		sb_printf(&sb,
			"{\"type\":\"%s\","
			"\"spec_version\":\"2.1\","
			"\"id\":\"%s--%s\","
			"\"value\":\"%s\"},",
			addrs.items[i].type, addrs.items[i].type,
			addrs.items[i].uuid, addrs.items[i].value);

	/* x-attack-type: the mmt-security rule. Its name is the rule
	 * description, or "mmt-security rule <id>" when descriptions are not
	 * reported. */
	sb_printf(&sb,
		"{\"type\":\"x-attack-type\","
		"\"id\":\"x-attack-type--%s\","
		"\"name\":\"", attack_uuid);
	if (description[0] != '\0')
		sb_json_string(&sb, description);
	else
		sb_printf(&sb, "mmt-security rule %s", rule_id);
	sb_printf(&sb,
		"\","
		"\"created\":\"%s\","
		"\"modified\":\"%s\","
		"\"extensions\":{"
		"\"x-attack-type-ext\":{"
		"\"extension_type\":\"new-sdo\","
		"\"priority\":\"%s\","
		"\"verdict\":\"",
		timestamp, timestamp, priority);
	sb_json_string(&sb, verdict);
	sb_printf(&sb, "\",\"rule_type\":\"");
	sb_json_string(&sb, rule_type);
	sb_printf(&sb,
		"\"}},"
		"\"external_references\":[{"
		"\"source_name\":\"mmt-security\","
		"\"external_id\":\"%s\"}]"
		"}]}",   /* end of x-attack-type, objects and bundle */
		rule_id);

	if (sb.overflow) {
		log_write(LOG_WARNING, "STIX bundle of rule %s does not fit in %zu bytes, "
		          "the alert is reported in CSV format", rule_id, out_size);
		return 0;
	}
	return 1;
}
