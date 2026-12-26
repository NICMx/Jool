#include <linux/module.h>
#include <linux/kernel.h>

#include "common/constants.h"
#include "framework/types.h"
#include "framework/unit_test.h"
#include "framework/skb_generator.h"
#include "mod/common/db/pool4/rfc6056.h"
#include "mod/common/steps/determine_incoming_tuple.h"
#include "mod/common/steps/filtering_and_updating.c"

MODULE_LICENSE(JOOL_LICENSE);
MODULE_AUTHOR("Roberto Aceves");
MODULE_AUTHOR("Alberto Leiva");
MODULE_DESCRIPTION("Unit tests for the Filtering module");

static struct xlator jool;

static int bib_count_fn(struct bib_entry const *bib, void *arg)
{
	int *count = arg;
	(*count)++;
	return 0;
}

static bool assert_bib_count(int expected, l4_protocol proto)
{
	int counter = 0;
	bool success = true;

	success &= ASSERT_INT(0, bib_foreach(jool.nat64.bib, proto, bib_count_fn, &counter, NULL), "foreach result");
	success &= ASSERT_INT(expected, counter, "computed count");

	return success;
}

static bool assert_bib_exists(char *addr6, u16 port6, char *addr4, u16 port4,
		l4_protocol proto, unsigned int session_count)
{
	struct bib_entry bib;
	struct ipv6_transport_addr tuple_addr;
	bool success = true;

	if (str_to_addr6(addr6, &tuple_addr.l3))
		return false;
	tuple_addr.l4 = port6;

	success &= ASSERT_INT(0, bib_find6(jool.nat64.bib, proto, &tuple_addr, &bib), "BIB exists");
	if (!success)
		return false;

	success &= ASSERT_ADDR6(addr6, &bib.addr6.l3, "IPv6 address");
	success &= ASSERT_UINT(port6, bib.addr6.l4, "IPv6 port");
	success &= ASSERT_ADDR4(addr4, &bib.addr4.l3, "IPv4 address");
	/* The IPv4 port is unpredictable. */
	success &= ASSERT_BOOL(proto, bib.l4_proto, "BIB proto");

	return success;
}

static int session_count_fn(struct session_entry const *session, void *arg)
{
	int *count = arg;
	(*count)++;
	return 0;
}

static bool assert_session_count(int expected, l4_protocol proto)
{
	int counter = 0;
	bool success = true;

	success &= ASSERT_INT(0, bib_foreach_session(&jool, proto, session_count_fn, &counter, NULL), "foreach result");
	success &= ASSERT_INT(expected, counter, "computed count");

	return success;
}

static int compare_session_foreach_cb(struct session_entry const *session,
		void *arg)
{
	struct session_entry *expected = arg;
	bool success = true;

	if (!session_equals(expected, session))
		return 0; /* Still not found; keep foreaching. */

	success &= ASSERT_INT(expected->proto, session->proto, "Session's proto");
	success &= ASSERT_INT(expected->state, session->state, "Session's state");
	success &= ASSERT_BOOL(expected->timer_type, session->timer_type, "Session's timer type");
	success &= ASSERT_BOOL(true, session->update_time != 0, "Session's update time");
	success &= ASSERT_ULONG(expected->timeout, session->timeout, "Session's timeout");
	success &= ASSERT_INT(expected->has_stored, session->has_stored, "Session's stored");

	/*
	 * Success? Interrupt the foreach positively.
	 * Failure? Interrupt the foreach negatively.
	 */
	return success ? 1 : -EINVAL;
}

static int session_exists(struct session_entry *session)
{
	/*
	 * This is the closest we have to a session finding function in the
	 * current API.
	 */
	return bib_foreach_session(&jool, session->proto, compare_session_foreach_cb, session, NULL);
}

static bool assert_session_exists(char *src6_addr, u16 src6_port,
		char *dst6_addr, u16 dst6_port,
		char *src4_addr, u16 src4_port,
		char *dst4_addr, u16 dst4_port,
		l4_protocol proto, u_int8_t state,
		session_timer_type timer_type, unsigned long timeout)
{
	struct session_entry expected;
	int result;

	if (str_to_addr6(src6_addr, &expected.src6.l3))
		return false;
	if (str_to_addr6(dst6_addr, &expected.dst6.l3))
		return false;
	if (str_to_addr4(src4_addr, &expected.src4.l3))
		return false;
	if (str_to_addr4(dst4_addr, &expected.dst4.l3))
		return false;
	expected.src6.l4 = src6_port;
	expected.dst6.l4 = dst6_port;
	expected.src4.l4 = src4_port;
	expected.dst4.l4 = dst4_port;
	expected.proto = proto;
	expected.state = state;
	expected.timer_type = timer_type;
	expected.update_time = 0;
	expected.timeout = msecs_to_jiffies(timeout * 1000);
	expected.has_stored = false;

	result = session_exists(&expected);
	if (result > 0)
		return true;
	else if (result < 0)
		return false;
	return ASSERT_BOOL(1, 0, "session search");
}

/**
 * Reinitializes @tuple (which is assumed to be an IPv6 tuple) into its
 * corresponding IPv4 tuple.
 *
 * It is assumed @tuple was already used in a IPv6 test. The "corresponding"
 * IPv4 tuple is the one that holds the inverse addresses in the opposite
 * direction.
 *
 * For example, if the previous packet was 1::1#22->3::3#44 and got translated
 * into 5.5.5.5#66->7.7.7.7#77, the "original" IPv6 tuple was 1::1#22->3::3#44,
 * and the corresponding IPv4 tuple is 7.7.7.7#77->5.5.5.5#66.
 */
static int invert_tuple(struct xlation *state)
{
	if (!state->entries.bib_set) {
		log_err("Session was expected to have a BIB entry.");
		return -ESRCH;
	}
	if (!state->entries.session_set) {
		log_err("Session was expected to have a session."); /* Lel */
		return -ESRCH;
	}

	state->in.tuple.src.addr4 = state->entries.session.dst4;
	state->in.tuple.dst.addr4 = state->entries.session.src4;
	state->in.tuple.l3_proto = L3PROTO_IPV4;
	return 0;
}

static bool
invert_packet(struct xlation *state, struct sk_buff **skb)
{
	struct iphdr *hdr4;
	struct udphdr *uhdr;

	if (create_skb4_udp("1.1.1.1", 1111, "2.2.2.2", 2222, 100, 32, skb))
		return false;
	if (invert_tuple(state))
		return false;

	hdr4 = ip_hdr(*skb);
	uhdr = udp_hdr(*skb);
	hdr4->saddr = state->in.tuple.src.addr4.l3.s_addr;
	uhdr->source = cpu_to_be16(state->in.tuple.src.addr4.l4);
	hdr4->daddr = state->in.tuple.dst.addr4.l3.s_addr;
	uhdr->dest = cpu_to_be16(state->in.tuple.dst.addr4.l4);

	if (pkt_init_ipv4(state, *skb))
		return false;

	return true;
}

static bool test_filtering_and_updating(void)
{
	struct xlation state;
	struct sk_buff *skb;
	bool success = true;

	xlation_init(&state, &jool);

	log_debug(&state, "== ICMPv4 errors should succeed but not affect the tables ==");
	if (create_skb4_icmp_error("8.7.6.5", "192.0.2.128", 100, 32, &skb))
		return false;
	if (pkt_init_ipv4(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(CONTINUE, filtering_and_updating(&state), "ICMP error 1");
	success &= assert_bib_count(0, L4PROTO_TCP);
	success &= assert_bib_count(0, L4PROTO_UDP);
	success &= assert_bib_count(0, L4PROTO_ICMP);
	success &= assert_session_count(0, L4PROTO_TCP);
	success &= assert_session_count(0, L4PROTO_UDP);
	success &= assert_session_count(0, L4PROTO_ICMP);

	kfree_skb(skb);
	if (!success)
		return false;

	log_debug(&state, "== ICMPv6 errors should succeed but not affect the tables ==");
	if (create_skb6_icmp_error("1::2", "3::3:4", 100, 32, &skb))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(CONTINUE, filtering_and_updating(&state), "ICMP error 2");
	success &= assert_bib_count(0, L4PROTO_TCP);
	success &= assert_bib_count(0, L4PROTO_UDP);
	success &= assert_bib_count(0, L4PROTO_ICMP);
	success &= assert_session_count(0, L4PROTO_TCP);
	success &= assert_session_count(0, L4PROTO_UDP);
	success &= assert_session_count(0, L4PROTO_ICMP);

	kfree_skb(skb);
	if (!success)
		return false;

	log_debug(&state, "== Hairpinning loops should be dropped ==");
	if (create_skb6_udp("3::1:2", 1212, "3::3:4", 3434, 100, 32, &skb))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(DROP, filtering_and_updating(&state), "Hairpinning");
	success &= assert_bib_count(0, L4PROTO_UDP);
	success &= assert_session_count(0, L4PROTO_UDP);

	kfree_skb(skb);
	if (!success)
		return false;

	log_debug(&state, "== Packets not headed to pool6 must not be translated ==");
	if (create_skb6_udp("1::2", 1212, "4::1", 3434, 100, 32, &skb))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(UNTRANSLATABLE, filtering_and_updating(&state), "Not pool6 packet");
	success &= assert_bib_count(0, L4PROTO_UDP);
	success &= assert_session_count(0, L4PROTO_UDP);

	kfree_skb(skb);
	if (!success)
		return false;

	log_debug(&state, "== Packets not headed to pool4 must not be translated ==");
	if (create_skb4_udp("8.7.6.5", 8765, "5.6.7.8", 5678, 100, 32, &skb))
		return false;
	if (pkt_init_ipv4(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(UNTRANSLATABLE, filtering_and_updating(&state), "Not pool4 packet");
	success &= assert_bib_count(0, L4PROTO_UDP);
	success &= assert_session_count(0, L4PROTO_UDP);

	kfree_skb(skb);
	if (!success)
		return false;

	log_debug(&state, "== Other IPv6 packets should survive validations ==");
	if (create_skb6_udp("1::2", 1212, "3::3:4", 3434, 100, 32, &skb))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(CONTINUE, filtering_and_updating(&state), "IPv6 success");
	success &= assert_bib_count(1, L4PROTO_UDP);
	success &= assert_session_count(1, L4PROTO_UDP);

	kfree_skb(skb);
	if (!success)
		return false;

	log_debug(&state, "== Other IPv4 packets should survive validations ==");
	if (!invert_packet(&state, &skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, filtering_and_updating(&state), "IPv4 success");
	success &= assert_bib_count(1, L4PROTO_UDP);
	success &= assert_session_count(1, L4PROTO_UDP);

	kfree_skb(skb);
	return success;
}

static bool test_udp(void)
{
	struct xlation state;
	struct sk_buff *skb;
	bool success = true;

	xlation_init(&state, &jool);

	log_debug(&state, "== An IPv4 packet attempts to be translated without state ==");
	if (create_skb4_udp("0.0.0.4", 3434, "192.0.2.128", 1024, 16, 32, &skb))
		return false;
	if (pkt_init_ipv4(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(UNTRANSLATABLE, ipv4_simple(&state), "result 1");
	success &= assert_bib_count(0, L4PROTO_UDP);
	success &= assert_session_count(0, L4PROTO_UDP);

	kfree_skb(skb);

	log_debug(&state, "== IPv6 packet gets translated correctly ==");
	if (create_skb6_udp("1::2", 1212, "3::4", 3434, 16, 32, &skb))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv6_simple(&state), "result 2");
	success &= assert_bib_count(1, L4PROTO_UDP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_UDP, 1);
	success &= assert_session_count(1, L4PROTO_UDP);
	success &= assert_session_exists("1::2", 1212, "3::4", 3434,
			"192.0.2.128", 1024, "0.0.0.4", 3434,
			L4PROTO_UDP, ESTABLISHED,
			SESSION_TIMER_EST, UDP_DEFAULT);

	kfree_skb(skb);

	log_debug(&state, "== Now that there's state, the IPv4 packet manages to traverse ==");
	if (!invert_packet(&state, &skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv4_simple(&state), "result 3");
	success &= assert_bib_count(1, L4PROTO_UDP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_UDP, 1);
	success &= assert_session_count(1, L4PROTO_UDP);
	success &= assert_session_exists("1::2", 1212, "3::4", 3434,
			"192.0.2.128", 1024, "0.0.0.4", 3434,
			L4PROTO_UDP, ESTABLISHED,
			SESSION_TIMER_EST, UDP_DEFAULT);

	kfree_skb(skb);

	return success;
}

static bool test_icmp(void)
{
	struct xlation state;
	struct sk_buff *skb;
	bool success = true;

	xlation_init(&state, &jool);

	log_debug(&state, "== IPv4 packet attempts to be translated without state ==");
	if (create_skb4_icmp_info("0.0.0.4", "192.0.2.128", 1024, 16, 32, &skb))
		return false;
	if (pkt_init_ipv4(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(UNTRANSLATABLE, ipv4_simple(&state), "result 1");
	success &= assert_bib_count(0, L4PROTO_ICMP);
	success &= assert_session_count(0, L4PROTO_ICMP);

	kfree_skb(skb);

	log_debug(&state, "== IPv6 packet gets translated correctly ==");
	if (create_skb6_icmp_info("1::2", "3::4", 1212, 16, 32, &skb))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;
	if (determine_in_tuple(&state) != VERDICT_CONTINUE)
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv6_simple(&state), "result 2");
	success &= assert_bib_count(1, L4PROTO_ICMP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_ICMP, 1);
	success &= assert_session_count(1, L4PROTO_ICMP);
	success &= assert_session_exists("1::2", 1212, "3::4", 1212,
			"192.0.2.128", 1024, "0.0.0.4", 1024,
			L4PROTO_ICMP, ESTABLISHED,
			SESSION_TIMER_EST, ICMP_DEFAULT);

	kfree_skb(skb);

	log_debug(&state, "== Now that there's state, the IPv4 packet manages to traverse ==");
	if (!invert_packet(&state, &skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv4_simple(&state), "result 3");
	success &= assert_bib_count(1, L4PROTO_ICMP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_ICMP, 1);
	success &= assert_session_count(1, L4PROTO_ICMP);
	success &= assert_session_exists("1::2", 1212, "3::4", 1212,
			"192.0.2.128", 1024, "0.0.0.4", 1024,
			L4PROTO_ICMP, ESTABLISHED,
			SESSION_TIMER_EST, ICMP_DEFAULT);

	kfree_skb(skb);

	return success;
}

/**
 * We'll just chain a handful of packets, since testing every combination would
 * take forever and the inner functions are tested in session db anyway.
 * The chain is V6 SYN --> V4 SYN --> V6 RST --> V6 SYN.
 */
static bool test_tcp(void)
{
	struct xlation state = { .jool = jool };
	struct sk_buff *skb;
	bool success = true;

	log_debug(&state, "== V6 SYN ==");
	if (init_tuple6(&state.in.tuple, "1::2", 1212, "3::4", 3434, L4PROTO_TCP))
		return false;
	if (create_tcp_packet(&skb, L3PROTO_IPV6, true, false, false))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv6_tcp(&state), "Closed-result");
	success &= assert_bib_count(1, L4PROTO_TCP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_TCP, 1);
	success &= assert_session_count(1, L4PROTO_TCP);
	success &= assert_session_exists("1::2", 1212, "3::4", 3434,
			"192.0.2.128", 1024, "0.0.0.4", 3434,
			L4PROTO_TCP, V6_INIT, SESSION_TIMER_TRANS, TCP_TRANS);

	kfree_skb(skb);

	log_debug(&state, "== V4 SYN ==");
	if (invert_tuple(&state))
		return false;
	if (create_tcp_packet(&skb, L3PROTO_IPV4, true, false, false))
		return false;
	if (pkt_init_ipv4(&state, skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv4_tcp(&state), "V6 init-result");
	success &= assert_bib_count(1, L4PROTO_TCP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_TCP, 1);
	success &= assert_session_count(1, L4PROTO_TCP);
	success &= assert_session_exists("1::2", 1212, "3::4", 3434,
			"192.0.2.128", 1024, "0.0.0.4", 3434,
			L4PROTO_TCP, ESTABLISHED, SESSION_TIMER_EST, TCP_EST);

	kfree_skb(skb);

	log_debug(&state, "== V6 RST ==");
	if (init_tuple6(&state.in.tuple, "1::2", 1212, "3::4", 3434, L4PROTO_TCP))
		return false;
	if (create_tcp_packet(&skb, L3PROTO_IPV6, false, true, false))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv6_tcp(&state), "Established-result");
	success &= assert_bib_count(1, L4PROTO_TCP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_TCP, 1);
	success &= assert_session_count(1, L4PROTO_TCP);
	success &= assert_session_exists("1::2", 1212, "3::4", 3434,
			"192.0.2.128", 1024, "0.0.0.4", 3434,
			L4PROTO_TCP, TRANS, SESSION_TIMER_TRANS, TCP_TRANS);

	kfree_skb(skb);

	log_debug(&state, "== V6 SYN ==");
	if (create_tcp_packet(&skb, L3PROTO_IPV6, true, false, false))
		return false;
	if (pkt_init_ipv6(&state, skb))
		return false;

	success &= ASSERT_VERDICT(CONTINUE, ipv6_tcp(&state), "Trans-result");
	success &= assert_bib_count(1, L4PROTO_TCP);
	success &= assert_bib_exists("1::2", 1212, "192.0.2.128", 1024, L4PROTO_TCP, 1);
	success &= assert_session_count(1, L4PROTO_TCP);
	success &= assert_session_exists("1::2", 1212, "3::4", 3434,
			"192.0.2.128", 1024, "0.0.0.4", 3434,
			L4PROTO_TCP, ESTABLISHED, SESSION_TIMER_EST, TCP_EST);

	kfree_skb(skb);

	return success;
}

#define T_EST SESSION_TIMER_EST
#define T_TRANS SESSION_TIMER_TRANS

/** A packet, and what the session is expected to look like after it. */
struct tcp_step {
	l3_protocol src;
	u8 flags; /* TCPHDR_* */
	tcp_state state;
	/* With tcp-est-after-handshake disabled, and enabled. */
	session_timer_type timer[2];
};

/** Allows IPv4 nodes to start connections towards 1::2#1212. */
static bool add_static_bib(void)
{
	struct bib_entry bib = { .l4_proto = L4PROTO_TCP, .is_static = true };

	if (str_to_addr6("1::2", &bib.addr6.l3))
		return false;
	bib.addr6.l4 = 1212;
	if (str_to_addr4("192.0.2.128", &bib.addr4.l3))
		return false;
	bib.addr4.l4 = 1024;

	return !bib_add_static(&jool, &bib);
}

/** The packets have no payload, like the ones from an actual handshake. */
static int create_empty_tcp_packet(struct sk_buff **skb,
		struct tcp_step const *step)
{
	struct tcphdr *hdr;
	int error;

	error = (step->src == L3PROTO_IPV6)
			? create_skb6_tcp("1::2", 1212, "3::4", 3434,
					0, 32, skb)
			: create_skb4_tcp("0.0.0.4", 3434, "192.0.2.128", 1024,
					0, 32, skb);
	if (error)
		return error;

	hdr = tcp_hdr(*skb);
	hdr->syn = !!(step->flags & TCPHDR_SYN);
	hdr->ack = !!(step->flags & TCPHDR_ACK);
	hdr->rst = !!(step->flags & TCPHDR_RST);
	hdr->fin = !!(step->flags & TCPHDR_FIN);

	return 0;
}

static bool __run_tcp_steps(struct tcp_step const *steps, unsigned int count,
		bool est_after_handshake)
{
	struct xlation state = { .jool = jool };
	struct tcp_step const *step;
	session_timer_type timer;
	struct sk_buff *skb;
	verdict result = VERDICT_DROP;
	unsigned int i;
	bool ok;
	bool success = true;

	state.jool.globals.nat64.tcp_est_after_handshake = est_after_handshake;

	if (steps[0].src == L3PROTO_IPV4 && !add_static_bib())
		return false;

	for (i = 0; i < count; i++) {
		step = &steps[i];
		timer = step->timer[est_after_handshake];

		if (create_empty_tcp_packet(&skb, step))
			return false;

		switch (step->src) {
		case L3PROTO_IPV6:
			if (init_tuple6(&state.in.tuple, "1::2", 1212,
					"3::4", 3434, L4PROTO_TCP))
				return false;
			if (pkt_init_ipv6(&state, skb))
				return false;
			result = ipv6_tcp(&state);
			break;
		case L3PROTO_IPV4:
			if (init_tuple4(&state.in.tuple, "0.0.0.4", 3434,
					"192.0.2.128", 1024, L4PROTO_TCP))
				return false;
			if (pkt_init_ipv4(&state, skb))
				return false;
			result = ipv4_tcp(&state);
			break;
		}

		ok = ASSERT_VERDICT(CONTINUE, result, "Verdict");
		ok &= assert_session_count(1, L4PROTO_TCP);
		ok &= assert_session_exists("1::2", 1212, "3::4", 3434,
				"192.0.2.128", 1024, "0.0.0.4", 3434,
				L4PROTO_TCP, step->state, timer,
				(timer == SESSION_TIMER_EST)
						? TCP_EST : TCP_TRANS);
		if (!ok)
			pr_err("  At steps[%u], tcp-est-after-handshake %s\n",
					i, est_after_handshake ? "on" : "off");
		success &= ok;

		kfree_skb(skb);
	}

	return success;
}

/**
 * Sends the packets of a single connection (1::2#1212 <-> 0.0.0.4#3434) through
 * the TCP state machine, and validates the session after each one of them.
 * Does this twice: With tcp-est-after-handshake disabled, then enabled.
 */
static bool run_tcp_steps(struct tcp_step const *steps, unsigned int count)
{
	bool success;

	success = __run_tcp_steps(steps, count, false);
	bib_flush(&jool);
	success &= __run_tcp_steps(steps, count, true);

	return success;
}

static bool test_tcp_handshake_v6(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		/* First SYN */
		{ L3PROTO_IPV6, TCPHDR_SYN,
				V6_INIT, { T_TRANS, T_TRANS } },
		/*
		 * The SYN-ACK does not finish the handshake...
		 * Flag off: 2 hours, even if the client never answers.
		 */
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		/*
		 * ...and neither do retransmissions...
		 * Flag off: Each one restarts the 2 hours.
		 */
		{ L3PROTO_IPV6, TCPHDR_SYN,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		/* ...but the client's ACK does. */
		{ L3PROTO_IPV6, TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_EST } },
		/* A late SYN-ACK does not restart it. */
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_EST } },
		/* A new connection reuses the dying session. */
		{ L3PROTO_IPV6, TCPHDR_RST,
				TRANS, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_SYN,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_EST } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

static bool test_tcp_handshake_v4(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV4, TCPHDR_SYN,
				V4_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_EST } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

/** The server closes the connection before the handshake finishes. */
static bool test_tcp_handshake_fin_v6(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV6, TCPHDR_SYN,
				V6_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		/* Flag off: Still 2 hours, though the server has closed. */
		{ L3PROTO_IPV4, TCPHDR_FIN | TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_TRANS } },
		/*
		 * Retransmissions and RSTs do not finish the handshake...
		 * Flag off: Each one restarts the 2 hours, even the RST.
		 */
		{ L3PROTO_IPV4, TCPHDR_FIN | TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_RST,
				V4_FIN_RCV, { T_EST, T_TRANS } },
		/* ...but the client's ACK does. */
		{ L3PROTO_IPV6, TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_EST } },
		{ L3PROTO_IPV6, TCPHDR_FIN | TCPHDR_ACK,
				V4_FIN_V6_FIN_RCV, { T_TRANS, T_TRANS } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

/** Same as above, except the server is on the IPv6 side. */
static bool test_tcp_handshake_fin_v4(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV4, TCPHDR_SYN,
				V4_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_FIN | TCPHDR_ACK,
				V6_FIN_RCV, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_FIN | TCPHDR_ACK,
				V6_FIN_RCV, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_SYN | TCPHDR_ACK,
				V6_FIN_RCV, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_RST,
				V6_FIN_RCV, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_ACK,
				V6_FIN_RCV, { T_EST, T_EST } },
		{ L3PROTO_IPV4, TCPHDR_FIN | TCPHDR_ACK,
				V4_FIN_V6_FIN_RCV, { T_TRANS, T_TRANS } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

/** The server gives up, but the client does not receive its RST. */
static bool test_tcp_handshake_rst(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV6, TCPHDR_SYN,
				V6_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_RST,
				TRANS, { T_TRANS, T_TRANS } },
		/*
		 * The client retries.
		 * Flag off: 2 hours for one SYN, though the server gave up.
		 */
		{ L3PROTO_IPV6, TCPHDR_SYN,
				ESTABLISHED, { T_EST, T_TRANS } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

/** Combines tcp-est-after-handshake with handle-rst-during-fin-rcv. */
static bool test_tcp_rst_during_fin_rcv(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV6, TCPHDR_SYN,
				V6_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_EST } },
		{ L3PROTO_IPV4, TCPHDR_FIN | TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_EST } },
		/* This is handle-rst-during-fin-rcv's doing. */
		{ L3PROTO_IPV4, TCPHDR_RST,
				V4_FIN_RCV, { T_TRANS, T_TRANS } },
		/* Flag off: The retransmission brings the 2 hours back. */
		{ L3PROTO_IPV4, TCPHDR_FIN | TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_TRANS } },
		/* The connection turns out to be alive. */
		{ L3PROTO_IPV6, TCPHDR_ACK,
				V4_FIN_RCV, { T_EST, T_EST } },
	};

	jool.globals.nat64.handle_rst_during_fin_rcv = true;
	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

/**
 * Starts a handshake which never finishes, then pretends that the transitory
 * timeout has passed.
 */
static bool expire_handshake(bool est_after_handshake, int expected_count)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV6, TCPHDR_SYN,
				V6_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN | TCPHDR_ACK,
				ESTABLISHED, { T_EST, T_TRANS } },
	};
	__u32 timeout = jool.globals.nat64.bib.ttl.tcp_trans;
	bool success;

	success = __run_tcp_steps(steps, ARRAY_SIZE(steps),
			est_after_handshake);

	jool.globals.nat64.bib.ttl.tcp_trans = 0;
	bib_clean(&jool);
	jool.globals.nat64.bib.ttl.tcp_trans = timeout;

	success &= assert_session_count(expected_count, L4PROTO_TCP);
	success &= assert_bib_count(expected_count, L4PROTO_TCP);

	return success;
}

static bool test_tcp_handshake_expiration(void)
{
	bool success;

	/* Flag off: The session survives, and keeps its pool4 port busy. */
	success = expire_handshake(false, 1);
	bib_flush(&jool);
	/* Flag on: Both are gone. */
	success &= expire_handshake(true, 0);

	return success;
}

static bool test_tcp_simultaneous_open_v6(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV6, TCPHDR_SYN,
				V6_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV4, TCPHDR_SYN,
				ESTABLISHED, { T_EST, T_EST } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

static bool test_tcp_simultaneous_open_v4(void)
{
	/* Packet, state, timers: { flag off, flag on } */
	static struct tcp_step const steps[] = {
		{ L3PROTO_IPV4, TCPHDR_SYN,
				V4_INIT, { T_TRANS, T_TRANS } },
		{ L3PROTO_IPV6, TCPHDR_SYN,
				ESTABLISHED, { T_EST, T_EST } },
	};

	return run_tcp_steps(steps, ARRAY_SIZE(steps));
}

static void defrag_dummy(struct net *ns)
{
	/* No code */
}

static int setup(void)
{
	int error;

	error = rfc6056_setup();
	if (error)
		goto rfc6056_fail;
	error = xlator_setup();
	if (error)
		goto xlator_fail;
	xlator_set_defrag(defrag_dummy);

	return 0;

xlator_fail:
	rfc6056_teardown();
rfc6056_fail:
	return error;
}

static void teardown(void)
{
	xlator_teardown();
	rfc6056_teardown();
	bib_teardown();
}

static int init(void)
{
	struct ipv6_prefix pool6;
	struct pool4_entry entry;
	int error;

	pool6.len = 96;
	error = str_to_addr6("3::", &pool6.addr);
	if (error)
		return error;

	error = xlator_add(XF_NETFILTER | XT_NAT64, INAME_DEFAULT, &pool6,
			&jool);
	if (error)
		return error;

	entry.mark = 0;
	entry.iterations = 0;
	entry.flags = ITERATIONS_SET | ITERATIONS_INFINITE;
	error = str_to_addr4("192.0.2.128", &entry.range.prefix.addr);
	if (error)
		goto fail;
	entry.range.prefix.len = 32;
	entry.range.ports.min = 1024;
	entry.range.ports.max = 1024;

	entry.proto = L4PROTO_TCP;
	error = pool4db_add(jool.nat64.pool4, &entry, NULL, false);
	if (error)
		goto fail;
	entry.proto = L4PROTO_UDP;
	error = pool4db_add(jool.nat64.pool4, &entry, NULL, false);
	if (error)
		goto fail;
	entry.proto = L4PROTO_ICMP;
	error = pool4db_add(jool.nat64.pool4, &entry, NULL, false);
	if (error)
		goto fail;

	return 0;

fail:
	xlator_put(&jool);
	xlator_rm(XT_NAT64, INAME_DEFAULT);
	return error;
}

static void clean(void)
{
	icmp64_pop();
	xlator_put(&jool);
	xlator_rm(XT_NAT64, INAME_DEFAULT);
}

static int filtering_test_init(void)
{
	struct test_group test = {
		.name = "Filtering and Updating",
		.setup_fn = setup,
		.teardown_fn = teardown,
		.init_fn = init,
		.clean_fn = clean,
	};

	if (test_group_begin(&test))
		return -EINVAL;

	test_group_test(&test, test_filtering_and_updating, "core function");
	test_group_test(&test, test_udp, "UDP");
	test_group_test(&test, test_icmp, "ICMP");
	test_group_test(&test, test_tcp, "test_tcp");
	test_group_test(&test, test_tcp_handshake_v6, "TCP handshake, IPv6 client");
	test_group_test(&test, test_tcp_handshake_v4, "TCP handshake, IPv4 client");
	test_group_test(&test, test_tcp_handshake_fin_v6, "TCP handshake, early FIN, IPv6 client");
	test_group_test(&test, test_tcp_handshake_fin_v4, "TCP handshake, early FIN, IPv4 client");
	test_group_test(&test, test_tcp_handshake_rst, "TCP handshake, early RST");
	test_group_test(&test, test_tcp_rst_during_fin_rcv, "FIN, RST, FIN");
	test_group_test(&test, test_tcp_handshake_expiration, "TCP handshake, expiration");
	test_group_test(&test, test_tcp_simultaneous_open_v6, "Simultaneous Open, IPv6 first");
	test_group_test(&test, test_tcp_simultaneous_open_v4, "Simultaneous Open, IPv4 first");

	return test_group_end(&test);
}

static void filtering_test_exit(void)
{
	/* No code. */
}

module_init(filtering_test_init);
module_exit(filtering_test_exit);
