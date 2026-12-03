/*
 * Unit check of the STIX 2.1 alert builder (src/modules/security/stix_format.c).
 *
 * Build and run (needs gcc, uuid-dev and the headers of MMT-Security and
 * MMT-DPI; no library of theirs is linked):
 *   make test-stix
 *
 * The alerts are built as mmt-security gives them to the probe: a rule
 * (rule_info_t) and an execution trace (mmt_array_t of message_t, one per
 * event). Checks priority / verdict / rule_type, the per-rule priority
 * override, the address SCOs taken from the typed trace attributes,
 * deterministic ids (one identity per probe and input source), the
 * timestamp precision and the overflow fallback.
 */
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <arpa/inet.h>

#include <types_defs.h>
#include "../../src/modules/security/stix_format.h"

static int failures = 0;

#define CHECK(cond, ...) do { \
	if (!(cond)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---------------------------------------------------------------------------
 * A fake alert: rule + trace
 * ------------------------------------------------------------------------- */
#define MAX_EV 4   /* events 1..MAX_EV-1; index 0 is unused as in mmt-security */
#define MAX_AT 12

typedef struct {
	rule_info_t       rule;
	mmt_array_t       events[MAX_EV];          /* rule.proto_atts_events */
	void             *ev_atts[MAX_EV][MAX_AT];
	proto_attribute_t pa[MAX_EV][MAX_AT];
	message_t         msgs[MAX_EV];
	message_element_t els[MAX_EV][MAX_AT];
	void             *trace_data[MAX_EV];
	mmt_array_t       trace;
} alert_t;

static void alert_init(alert_t *a, uint32_t id, const char *type) {
	memset(a, 0, sizeof(*a));
	a->rule.id = id;
	a->rule.type_string = type;
	a->rule.events_count = MAX_EV - 1;
	a->rule.proto_atts_events = a->events;
	for (int i = 0; i < MAX_EV; i++) {
		a->events[i].data = a->ev_atts[i];
		a->msgs[i].elements = a->els[i];
	}
	a->trace.data = a->trace_data;
	a->trace.elements_count = MAX_EV;
}

/* Set the time and packet counter of event @ev and put it in the trace. */
static void alert_event(alert_t *a, int ev, long sec, long usec, uint64_t counter) {
	struct timeval t = { .tv_sec = sec, .tv_usec = usec };
	a->msgs[ev].timestamp = mmt_sec_encode_timeval(&t);
	a->msgs[ev].counter = counter;
	a->trace_data[ev] = &a->msgs[ev];
}

/* Add attribute proto.att to the message of event @ev; @in_rule = 0 adds it
 * to the message only (an attribute of another rule). */
static void alert_att(alert_t *a, int ev, const char *proto, const char *att,
                      uint32_t pid, uint32_t aid, int dpi_type, const void *data, int in_rule) {
	int data_type = (dpi_type == MMT_STRING_DATA) ? MMT_SEC_MSG_DATA_TYPE_STRING
	                                              : MMT_SEC_MSG_DATA_TYPE_BINARY;
	message_t *m = &a->msgs[ev];
	m->elements[m->elements_count++] =
		(message_element_t){ .proto_id = pid, .att_id = aid, .data_type = data_type, .data = (void *)data };
	if (in_rule) {
		mmt_array_t *e = &a->events[ev];
		proto_attribute_t *p = &a->pa[ev][e->elements_count];
		*p = (proto_attribute_t){ .proto = proto, .att = att, .proto_id = pid, .att_id = aid,
		                          .data_type = data_type, .dpi_type = dpi_type };
		e->data[e->elements_count++] = p;
	}
}

/* IPv4 address as mmt-security stores it: 4 bytes, network order */
static uint8_t IP_A[4] = { 10, 0, 0, 1 }, IP_B[4] = { 10, 0, 0, 2 },
               IP_C[4] = { 192, 168, 1, 7 }, IP_ZERO[4] = { 0 };
static uint8_t MAC_A[6] = { 0x00, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f },
               MAC_BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* ICMP-like alert of rule @id: event 1 with ip.src = 10.0.0.1, ip.dst = 10.0.0.2 */
static void alert_icmp(alert_t *a, uint32_t id, const char *type) {
	alert_init(a, id, type);
	alert_event(a, 1, 1682506925, 89123, 3);
	alert_att(a, 1, "ip", "src", 178, 12, MMT_DATA_IP_ADDR, IP_A, 1);
	alert_att(a, 1, "ip", "dst", 178, 13, MMT_DATA_IP_ADDR, IP_B, 1);
}

/* ---------------------------------------------------------------------------
 * Building and reading bundles
 * ------------------------------------------------------------------------- */
static char out[8192];

static int build_full(const alert_t *a, const char *verdict, const char *desc,
                      long sec, long usec, unsigned probe, const char *src) {
	struct timeval ts = { .tv_sec = sec, .tv_usec = usec };
	return construct_alert_stix_format(&a->rule, verdict, desc, &a->trace, &ts,
	                                   probe, src, out, sizeof(out));
}

static int build_src(const alert_t *a, long sec, long usec, unsigned probe, const char *src) {
	return build_full(a, "detected", "d", sec, usec, probe, src);
}

static int build(const alert_t *a, long sec, long usec, unsigned probe) {
	return build_src(a, sec, usec, probe, "/data/input/x.pcap");
}

/* Copy the string value of the first "<key>": "<value>" into @val. */
static const char *get(const char *json, const char *key, char *val, size_t n) {
	char pat[64];
	snprintf(pat, sizeof(pat), "\"%s\":\"", key);
	const char *p = json ? strstr(json, pat) : NULL;
	val[0] = '\0';
	if (!p)
		return NULL;
	p += strlen(pat);
	const char *e = strchr(p, '"');
	size_t l = (size_t)(e - p) < n - 1 ? (size_t)(e - p) : n - 1;
	memcpy(val, p, l);
	val[l] = '\0';
	return val;
}

/* Copy the identity object of the last bundle into @ident and its id into @id. */
static void identity_of(char *ident, size_t n, char *id, size_t idn) {
	const char *p = strstr(out, "\"type\":\"identity\"");
	const char *e = p ? strstr(p, "\"type\":\"observed-data\"") : NULL;
	snprintf(ident, n, "%.*s", e ? (int)(e - p) : 0, p ? p : "");
	id[0] = '\0';
	if (p)
		get(p, "id", id, idn);
}

/* Values of the address SCOs of the last bundle, in bundle order, as
 * "<type>=<value> <type>=<value> ...". */
static const char *addresses(char *buf, size_t n) {
	buf[0] = '\0';
	const char *p = strstr(out, "\"type\":\"observed-data\"");
	while (p && (p = strstr(p + 1, "\"type\":\"")) != NULL) {
		char type[32], value[64];
		get(p, "type", type, sizeof type);
		if (strcmp(type, "ipv4-addr") && strcmp(type, "ipv6-addr") && strcmp(type, "mac-addr"))
			continue;
		get(p, "value", value, sizeof value);
		size_t l = strlen(buf);
		snprintf(buf + l, n - l, "%s%s=%s", l ? " " : "", type, value);
	}
	return buf;
}

static void expect(const alert_t *a, const char *verdict, const char *prio, const char *type) {
	char v[128];
	CHECK(build_full(a, verdict, "d", 1682506925, 89123, 3, "x"), "bundle not built for rule %u", a->rule.id);
	CHECK(strcmp(get(out, "priority", v, sizeof v) ? v : "", prio) == 0, "rule %u: priority %s != %s", a->rule.id, v, prio);
	CHECK(strcmp(get(out, "verdict", v, sizeof v) ? v : "", verdict) == 0, "rule %u: verdict %s != %s", a->rule.id, v, verdict);
	CHECK(strcmp(get(out, "rule_type", v, sizeof v) ? v : "", type) == 0, "rule %u: rule_type %s != %s", a->rule.id, v, type);
}

int main(void) {
	alert_t a, b;
	char x[512], y[512], v[128];

	/* --- priority, verdict and rule type ---------------------------------- */
	CHECK(stix_format_set_priority(NULL), "NULL spec");
	alert_icmp(&a, 20, "attack");   expect(&a, "detected", "high", "attack");
	alert_icmp(&a, 21, "evasion");  expect(&a, "detected", "medium", "evasion");
	alert_icmp(&a, 22, "security"); expect(&a, "not_respected", "medium", "security");
	alert_icmp(&a, 23, "test");     expect(&a, "detected", "low", "test");
	alert_icmp(&a, 24, "other");    expect(&a, "detected", "medium", "other");

	/* per-rule override: only the listed rules change */
	CHECK(stix_format_set_priority(" (critical:4,5) (Low: 20-21 ,56)"), "valid spec rejected");
	alert_icmp(&a, 4, "attack");   expect(&a, "detected", "critical", "attack");
	alert_icmp(&a, 5, "attack");   expect(&a, "detected", "critical", "attack");
	alert_icmp(&a, 20, "attack");  expect(&a, "detected", "low", "attack");
	alert_icmp(&a, 21, "evasion"); expect(&a, "detected", "low", "evasion");
	alert_icmp(&a, 56, "attack");  expect(&a, "detected", "low", "attack");
	alert_icmp(&a, 6, "attack");   expect(&a, "detected", "high", "attack");
	alert_icmp(&a, 22, "attack");  expect(&a, "detected", "high", "attack");

	/* malformed specs are rejected and clear the override */
	const char *bad[] = { "critical:4", "(urgent:4)", "(high:)", "(high:5-4)", "(high:4", "(high:4;5)", "(high:a)",
		"(high:4294967296)", "(high:1-4294967296)", "(high:18446744073709551615)",
		"(high:99999999999999999999999999)", "(high:1-99999999999999999999999999)" };
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		CHECK(!stix_format_set_priority(bad[i]), "malformed spec accepted: %s", bad[i]);
	alert_icmp(&a, 4, "attack"); expect(&a, "detected", "high", "attack");
	CHECK(stix_format_set_priority(""), "empty spec");
	CHECK(stix_format_set_priority("(critical:4294967295)(low:4294967290-4294967295)"), "UINT32_MAX rejected");
	alert_icmp(&a, 4294967295u, "attack"); expect(&a, "detected", "critical", "attack");
	alert_icmp(&a, 4294967294u, "attack"); expect(&a, "detected", "low", "attack");
	CHECK(stix_format_set_priority(NULL), "NULL spec");

	/* --- description --------------------------------------------------------- */
	alert_icmp(&a, 20, "attack");
	build_full(&a, "detected", "say \"hi\"\n\\", 1682506925, 89123, 3, "x");
	CHECK(strstr(out, "\"name\":\"say \\\"hi\\\"\\n\\\\\"") != NULL, "description not escaped in name: %s", out);
	CHECK(strstr(out, "\"description\":\"say \\\"hi\\\"\\n\\\\\"") != NULL, "description not escaped");
	build_full(&a, "detected", "", 1682506925, 89123, 3, "x");
	CHECK(strcmp(get(strstr(out, "x-attack-type--"), "name", v, sizeof v), "mmt-security rule 20") == 0, "name without description: %s", v);
	build_full(&a, "detected", NULL, 1682506925, 89123, 3, "x");
	CHECK(strcmp(get(strstr(out, "x-attack-type--"), "name", v, sizeof v), "mmt-security rule 20") == 0, "name with NULL description: %s", v);
	CHECK(strstr(out, "\"external_id\":\"20\"") != NULL, "no external_id");

	/* --- addresses from the typed trace --------------------------------------- */
	alert_icmp(&a, 20, "attack");
	build(&a, 1682506925, 89123, 3);
	CHECK(strcmp(addresses(x, sizeof x), "ipv4-addr=10.0.0.1 ipv4-addr=10.0.0.2") == 0, "icmp addresses: %s", x);

	/* compact JSON: no newline, no indentation, no space around separators */
	CHECK(strchr(out, '\n') == NULL, "newline in the bundle");
	CHECK(strstr(out, "  ") == NULL && strstr(out, "\": ") == NULL && strstr(out, "\":[ ") == NULL
	      && strstr(out, ", ") == NULL && strstr(out, "{ ") == NULL && strstr(out, " }") == NULL,
	      "space between JSON tokens: %s", out);
	CHECK(strncmp(out, "{\"type\":\"bundle\",\"id\":\"bundle--", 30) == 0, "bundle start: %.40s", out);
	CHECK(strcmp(out + strlen(out) - 3, "}]}") == 0, "bundle end: %s", out + strlen(out) - 10);

	/* source and destination first, even if the trace gives the destination
	 * first; then every other address in trace order, once; broadcast MAC and
	 * attributes of other rules ignored; IPv6 in canonical form */
	{
		struct in6_addr v6;
		inet_pton(AF_INET6, "2001:DB8:0:0::1", &v6);
		alert_init(&a, 30, "attack");
		alert_event(&a, 1, 1682506925, 1, 10);
		alert_att(&a, 1, "ethernet", "src", 99, 3, MMT_DATA_MAC_ADDR, MAC_A, 1);
		alert_att(&a, 1, "ethernet", "dst", 99, 2, MMT_DATA_MAC_ADDR, MAC_BCAST, 1);
		alert_att(&a, 1, "ip", "dst", 178, 13, MMT_DATA_IP_ADDR, IP_B, 1);
		alert_att(&a, 1, "ip", "src", 178, 12, MMT_DATA_IP_ADDR, IP_A, 1);
		alert_att(&a, 1, "ip", "tos", 178, 3, MMT_DATA_IP_ADDR, IP_C, 0);   /* not in this rule */
		alert_event(&a, 2, 1682506925, 2, 11);
		alert_att(&a, 2, "ip", "src", 178, 12, MMT_DATA_IP_ADDR, IP_C, 1);   /* later event */
		alert_att(&a, 2, "ip", "dst", 178, 13, MMT_DATA_IP_ADDR, IP_A, 1);   /* duplicate */
		alert_att(&a, 2, "ipv6", "src", 182, 7, MMT_DATA_IP6_ADDR, &v6, 1);
		build(&a, 1682506925, 89123, 3);
		CHECK(strcmp(addresses(x, sizeof x),
		             "ipv4-addr=10.0.0.1 ipv4-addr=10.0.0.2 mac-addr=00:1b:2c:3d:4e:5f "
		             "ipv4-addr=192.168.1.7 ipv6-addr=2001:db8::1") == 0, "mixed addresses: %s", x);
		/* every SCO is referenced by the observed-data */
		const char *refs = strstr(out, "\"object_refs\"");
		const char *end = refs ? strstr(refs, "]") : NULL;
		CHECK(refs && end && strstr(refs, "ipv6-addr--") < end && strstr(refs, "mac-addr--") < end,
		      "SCOs not in object_refs");
	}

	/* an ARP alert: no IP layer, addresses of the ARP header; the unspecified
	 * sender IP of an ARP probe is skipped */
	alert_init(&a, 40, "attack");
	alert_event(&a, 1, 1682506925, 1, 10);
	alert_att(&a, 1, "arp", "ar_sip", 30, 7, MMT_DATA_IP_ADDR, IP_ZERO, 1);
	alert_att(&a, 1, "arp", "ar_sha", 30, 6, MMT_DATA_MAC_ADDR, MAC_A, 1);
	alert_att(&a, 1, "arp", "ar_tip", 30, 9, MMT_DATA_IP_ADDR, IP_C, 1);
	build(&a, 1682506925, 89123, 3);
	CHECK(strcmp(addresses(x, sizeof x), "mac-addr=00:1b:2c:3d:4e:5f ipv4-addr=192.168.1.7") == 0, "arp addresses: %s", x);

	/* an unspecified ip.src is still the source (as in the CSV report) */
	alert_init(&a, 41, "attack");
	alert_event(&a, 1, 1682506925, 1, 10);
	alert_att(&a, 1, "ip", "src", 178, 12, MMT_DATA_IP_ADDR, IP_ZERO, 1);
	build(&a, 1682506925, 89123, 3);
	CHECK(strcmp(addresses(x, sizeof x), "ipv4-addr=0.0.0.0") == 0, "unspecified source: %s", x);

	/* application protocols carrying the IPs as strings: <proto>.src_ip /
	 * dst_ip, case-insensitive; an invalid string is ignored */
	alert_init(&a, 50, "attack");
	alert_event(&a, 1, 1682506925, 1, 10);
	alert_att(&a, 1, "cicflow_data", "Src_IP", 800, 1, MMT_STRING_DATA, "not an ip", 1);
	alert_event(&a, 2, 1682506925, 2, 11);
	alert_att(&a, 2, "cicflow_data", "Dst_IP", 800, 2, MMT_STRING_DATA, "172.16.0.9", 1);
	alert_att(&a, 2, "cicflow_data", "Src_IP", 800, 1, MMT_STRING_DATA, "172.16.0.8", 1);
	alert_att(&a, 2, "cicflow_data", "label", 800, 3, MMT_STRING_DATA, "10.9.9.9", 1);   /* not an address attribute */
	build(&a, 1682506925, 89123, 3);
	CHECK(strcmp(addresses(x, sizeof x), "ipv4-addr=172.16.0.8 ipv4-addr=172.16.0.9") == 0, "string addresses: %s", x);

	/* ip.src wins over an application src_ip */
	alert_att(&a, 2, "ip", "src", 178, 12, MMT_DATA_IP_ADDR, IP_A, 1);
	build(&a, 1682506925, 89123, 3);
	CHECK(strncmp(addresses(x, sizeof x), "ipv4-addr=10.0.0.1 ipv4-addr=172.16.0.9", 39) == 0, "ip.src not first: %s", x);

	/* empty trace, NULL trace: a bundle without address */
	alert_init(&a, 60, "attack");
	CHECK(build(&a, 1682506925, 89123, 3), "no bundle for an empty trace");
	CHECK(addresses(x, sizeof x)[0] == '\0', "addresses in an empty trace: %s", x);
	{
		struct timeval ts = { 1682506925, 89123 };
		CHECK(construct_alert_stix_format(&a.rule, "detected", "d", NULL, &ts, 3, "x", out, sizeof out),
		      "no bundle for a NULL trace");
		CHECK(!construct_alert_stix_format(NULL, "detected", "d", NULL, &ts, 3, "x", out, sizeof out),
		      "bundle for a NULL rule");
	}

	/* --- deterministic ids ---------------------------------------------------- */
	alert_icmp(&a, 20, "attack");
	build(&a, 1682506925, 89123, 3); get(out, "id", x, sizeof x);
	char first[8192]; strcpy(first, out);
	build(&a, 1682506925, 89123, 3); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) == 0 && strcmp(first, out) == 0, "same alert gives different bundles");
	CHECK(strncmp(x, "bundle--", 8) == 0 && x[8 + 14] == '4' && strchr("89ab", x[8 + 19]), "bundle id is not UUIDv4-shaped: %s", x);
	build(&a, 1682506925, 89124, 3); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) != 0, "1 us later gives the same bundle id");
	build(&a, 1682506925, 89123, 4); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) != 0, "other probe gives the same bundle id");
	alert_icmp(&b, 21, "attack");
	build(&b, 1682506925, 89123, 3); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) != 0, "other rule gives the same bundle id");
	alert_icmp(&b, 20, "attack");
	b.msgs[1].counter = 4;   /* another packet */
	build(&b, 1682506925, 89123, 3); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) != 0, "other packet counter gives the same bundle id");
	alert_icmp(&b, 20, "attack");
	alert_event(&b, 1, 1682506925, 89000, 3);   /* same packet counter, other packet time */
	build(&b, 1682506925, 89123, 3); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) != 0, "other event time gives the same bundle id");
	alert_icmp(&b, 20, "attack");
	alert_event(&b, 2, 1682506925, 89100, 2);   /* one more event */
	build(&b, 1682506925, 89123, 3); get(out, "id", y, sizeof y);
	CHECK(strcmp(x, y) != 0, "an extra event gives the same bundle id");

	/* objects of one bundle have distinct ids */
	build(&a, 1682506925, 89123, 3);
	const char *types[] = { "bundle", "identity", "observed-data", "x-attack-type" };
	char ids[4][64];
	for (int i = 0; i < 4; i++) {
		char pat[64];
		snprintf(pat, sizeof pat, "\"id\":\"%s--", types[i]);
		const char *p = strstr(out, pat);
		CHECK(p != NULL, "no %s id", types[i]);
		snprintf(ids[i], sizeof ids[i], "%.36s", p ? p + strlen(pat) : "");
		for (int j = 0; j < i; j++)
			CHECK(strcmp(ids[i], ids[j]) != 0, "%s and %s share a uuid", types[i], types[j]);
	}

	/* --- one identity per probe and input source ------------------------------- */
	{
		char ia[2048], ib[2048], ic[2048], id_a[64], id_b[64], id_c[64];
		alert_icmp(&b, 21, "evasion");
		build(&a, 1682506925, 89123, 3);
		identity_of(ia, sizeof ia, id_a, sizeof id_a);
		CHECK(strstr(ia, "\"created\":\"1970-01-01T00:00:00.000Z\"") != NULL, "identity created is not the epoch");
		build(&b, 1700000000, 5, 3);
		identity_of(ib, sizeof ib, id_b, sizeof id_b);
		CHECK(strcmp(ia, ib) == 0, "identity differs between two alerts of one probe");
		build(&a, 1682506925, 89123, 4);
		identity_of(ic, sizeof ic, id_c, sizeof id_c);
		CHECK(strcmp(id_a, id_c) != 0, "probes 3 and 4 share an identity id");
		CHECK(id_a[10 + 14] == '4', "identity id is not v4-shaped: %s", id_a);

		build_src(&a, 1682506925, 89123, 3, "eth0");
		identity_of(ia, sizeof ia, id_a, sizeof id_a);
		build_src(&b, 1700000000, 5, 3, "eth0");
		identity_of(ib, sizeof ib, id_b, sizeof id_b);
		CHECK(strcmp(ia, ib) == 0, "identity differs between two alerts of one probe on one input");
		build_src(&a, 1682506925, 89123, 3, "eth1");
		identity_of(ic, sizeof ic, id_c, sizeof id_c);
		CHECK(strcmp(id_a, id_c) != 0, "inputs eth0 and eth1 of probe 3 share identity %s", id_a);
		CHECK(strstr(ic, "\"input-source\":\"eth1\"") != NULL, "input-source not in identity: %s", ic);
		/* the alert ids do not depend on the input source */
		build_src(&a, 1682506925, 89123, 3, "eth0"); get(out, "id", x, sizeof x);
		build_src(&a, 1682506925, 89123, 3, "eth1"); get(out, "id", y, sizeof y);
		CHECK(strcmp(x, y) == 0, "bundle id depends on the input source");
		/* no input source: still a bundle, with its own identity */
		CHECK(build_src(&a, 1682506925, 89123, 3, NULL), "no bundle without input source");
		identity_of(ic, sizeof ic, id_c, sizeof id_c);
		CHECK(strcmp(id_a, id_c) != 0, "empty input source shares an identity");
		/* the separator keeps (probe 1, input "2x") and (probe 12, input "x") apart */
		build_src(&a, 1682506925, 89123, 1, "2x"); identity_of(ia, sizeof ia, id_a, sizeof id_a);
		build_src(&a, 1682506925, 89123, 12, "x"); identity_of(ib, sizeof ib, id_b, sizeof id_b);
		CHECK(strcmp(id_a, id_b) != 0, "probe 1 input 2x and probe 12 input x share an identity");
	}

	/* --- timestamps: created ms, first/last_observed us ------------------------ */
	build(&a, 1682506925, 89123, 3);
	CHECK(strcmp(get(strstr(out, "\"type\":\"observed-data\""), "created", v, sizeof v), "2023-04-26T11:02:05.089Z") == 0, "created %s", v);
	CHECK(strcmp(get(out, "first_observed", v, sizeof v), "2023-04-26T11:02:05.089123Z") == 0, "first_observed %s", v);
	CHECK(strcmp(get(out, "last_observed", v, sizeof v), "2023-04-26T11:02:05.089123Z") == 0, "last_observed %s", v);
	build(&a, 1682506925, 7, 3);
	CHECK(strcmp(get(out, "first_observed", v, sizeof v), "2023-04-26T11:02:05.000007Z") == 0, "first_observed %s", v);

	/* --- a bundle that does not fit is refused (caller falls back to CSV) ------- */
	{
		struct timeval ts = { 1682506925, 89123 };
		char small[512];
		CHECK(!construct_alert_stix_format(&a.rule, "detected", "d", &a.trace, &ts, 3, "x", small, sizeof small),
		      "bundle reported as built in a 512-byte buffer");
	}

	printf("%s (%d failure%s)\n", failures ? "FAIL" : "PASS", failures, failures == 1 ? "" : "s");
	return failures != 0;
}
