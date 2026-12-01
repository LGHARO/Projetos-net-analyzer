#include "../../include/packet/packet.hpp"
#include <cstring>

/*
 * Traduz o `icmp_type` para um valor do enum. Os números diferem entre
 * ICMPv4 (RFC 792) e ICMPv6 (RFC 4443), por isso há um switch para cada.
 */
ApplicationProtocol Packet::classify_icmp() const {
	if (transport_protocol == TransportProtocol::ICMP) {
		switch (icmp_type) {
		case 0:
			return ApplicationProtocol::ICMP_ECHO_REPLY;
		case 3:
			return ApplicationProtocol::ICMP_UNREACHABLE;
		case 8:
			return ApplicationProtocol::ICMP_ECHO_REQUEST;
		case 11:
			return ApplicationProtocol::ICMP_TIME_EXCEEDED;
		default:
			return ApplicationProtocol::ICMP_OTHER;
		}
	}

	/* ICMPv6 */
	switch (icmp_type) {
	case 1:
		return ApplicationProtocol::ICMP_UNREACHABLE;
	case 3:
		return ApplicationProtocol::ICMP_TIME_EXCEEDED;
	case 128:
		return ApplicationProtocol::ICMP_ECHO_REQUEST;
	case 129:
		return ApplicationProtocol::ICMP_ECHO_REPLY;
	case 133: // Router Solicitation
	case 134: // Router Advertisement
	case 135: // Neighbor Solicitation
	case 136: // Neighbor Advertisement
	case 137: // Redirect
		return ApplicationProtocol::ICMP_NEIGHBOR_DISC;
	default:
		return ApplicationProtocol::ICMP_OTHER;
	}
}

ApplicationProtocol Packet::get_application_protocol() {
	/* ICMP não tem portas nem payload de aplicação: classifica pelo type e sai */
	if (transport_protocol == TransportProtocol::ICMP || transport_protocol == TransportProtocol::ICMP6) {
		return classify_icmp();
	}

	if (payload_ptr != nullptr && payload_len >= 4) {
		if (transport_protocol == TransportProtocol::TCP) {
			if (memcmp(payload_ptr, "GET ", 4) == 0 || memcmp(payload_ptr, "POST", 4) == 0 ||
				memcmp(payload_ptr, "HEAD", 4) == 0 || memcmp(payload_ptr, "PUT ", 4) == 0 ||
				memcmp(payload_ptr, "HTTP", 4) == 0) {
				return ApplicationProtocol::HTTP;
			}
		}

		if ((src_port == 53 || dst_port == 53) && payload_len >= 12) {
			return ApplicationProtocol::DNS;
		}

		if (transport_protocol == TransportProtocol::TCP) {
			if (payload_ptr[0] == 0x16 && payload_ptr[1] == 0x03) {
				return ApplicationProtocol::HTTPS;
			}
		}
	}

	const uint16_t port = (src_port < dst_port) ? src_port : dst_port;

	if (transport_protocol == TransportProtocol::TCP) {
		switch (port) {
		case 21:
			return ApplicationProtocol::FTP;
		case 22:
			return ApplicationProtocol::SSH;
		case 25:
			return ApplicationProtocol::SMTP;
		case 53:
			return ApplicationProtocol::DNS;
		case 80:
			return ApplicationProtocol::HTTP;
		case 443:
			return ApplicationProtocol::HTTPS;
		default:
			return ApplicationProtocol::UNKNOWN;
		}
	}

	if (transport_protocol == TransportProtocol::UDP) {
		switch (port) {
		case 53:
			return ApplicationProtocol::DNS;
		case 443:
			return ApplicationProtocol::QUIC;
		case 123:
			return ApplicationProtocol::NTP;
		default:
			return ApplicationProtocol::UNKNOWN;
		}
	}

	return ApplicationProtocol::UNKNOWN;
}
