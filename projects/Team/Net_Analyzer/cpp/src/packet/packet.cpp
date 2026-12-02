#include "../../include/packet/packet.hpp"
#include <algorithm>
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

/*
 * ===== Desafio 5: log de consultas DNS =====
 *
 * Mensagem DNS (RFC 1035 §4.1):
 *
 *   bytes 0-1   ID
 *   bytes 2-3   flags   (bit 15 = QR: 0 consulta, 1 resposta)
 *   bytes 4-5   QDCOUNT (nº de perguntas)
 *   bytes 6-11  ANCOUNT, NSCOUNT, ARCOUNT
 *   bytes 12+   question section:
 *                 QNAME  = sequência de labels prefixados pelo tamanho,
 *                          terminada por 0x00  (\x03www\x07example\x03com\x00)
 *                 QTYPE  (2 bytes)
 *                 QCLASS (2 bytes)
 *
 * Sobre TCP a mensagem vem precedida de 2 bytes com o seu tamanho (RFC 1035 §4.2.2).
 *
 * O payload vem da rede, então é tratado como hostil: toda leitura é checada
 * contra o tamanho realmente capturado, e bytes fora de [A-Za-z0-9-_*] são
 * escapados como \xHH antes de irem para a TUI/exports (um label pode conter
 * '.', aspas, ESC de terminal, \0 ...).
 */
namespace {

constexpr std::size_t DNS_HEADER_LEN = 12;
constexpr std::size_t DNS_MAX_NAME_LEN = 255; // limite do formato wire (RFC 1035 §2.3.4)

uint16_t read_u16(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }

void append_escaped_label(std::string &out, const uint8_t *label, std::size_t len) {
	static constexpr char HEX[] = "0123456789abcdef";
	for (std::size_t i = 0; i < len; ++i) {
		const uint8_t c = label[i];
		/* checagem ASCII explícita: std::isalnum depende do locale */
		const bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
		if (alnum || c == '-' || c == '_' || c == '*') {
			out += static_cast<char>(c);
		} else {
			out += "\\x";
			out += HEX[c >> 4];
			out += HEX[c & 0x0F];
		}
	}
}

} // namespace

void Packet::parse_dns() {
	if (payload_ptr == nullptr) {
		return;
	}

	const uint8_t *msg = payload_ptr;
	std::size_t len = std::min<std::size_t>(payload_len, payload_caplen);

	if (transport_protocol == TransportProtocol::TCP) {
		/* pula o prefixo de tamanho do DNS-sobre-TCP */
		if (len < 2) {
			return;
		}
		msg += 2;
		len -= 2;
	}

	if (len < DNS_HEADER_LEN) {
		return;
	}

	const uint16_t flags = read_u16(msg + 2);
	const uint16_t qdcount = read_u16(msg + 4);
	if (qdcount == 0) {
		return;
	}

	std::string name;
	std::size_t wire_len = 0; // tamanho do nome no formato wire, para aplicar o limite de 255
	std::size_t pos = DNS_HEADER_LEN;

	while (true) {
		if (pos >= len) {
			return; // truncado
		}
		const uint8_t label_len = msg[pos++];
		if (label_len == 0) {
			break; // label raiz: fim do QNAME
		}
		/*
		 * 0xC0 = ponteiro de compressão; 0x40/0x80 são reservados.
		 * Na primeira pergunta não há nada anterior para onde apontar,
		 * então tratamos como malformado.
		 */
		if ((label_len & 0xC0) != 0) {
			return;
		}
		if (pos + label_len > len) {
			return; // label ultrapassa o buffer capturado
		}
		wire_len += 1U + label_len;
		if (wire_len + 1U > DNS_MAX_NAME_LEN) {
			return;
		}
		if (!name.empty()) {
			name += '.';
		}
		append_escaped_label(name, msg + pos, label_len);
		pos += label_len;
	}

	if (pos + 4 > len) {
		return; // falta QTYPE/QCLASS
	}

	dns_qtype = read_u16(msg + pos);
	dns_response = (flags & 0x8000U) != 0;
	dns_query = name.empty() ? "." : std::move(name);
}

std::string dns_qtype_to_str(uint16_t qtype) {
	switch (qtype) {
	case 1:
		return "A";
	case 2:
		return "NS";
	case 5:
		return "CNAME";
	case 6:
		return "SOA";
	case 12:
		return "PTR";
	case 15:
		return "MX";
	case 16:
		return "TXT";
	case 28:
		return "AAAA";
	case 33:
		return "SRV";
	case 35:
		return "NAPTR";
	case 43:
		return "DS";
	case 48:
		return "DNSKEY";
	case 64:
		return "SVCB";
	case 65:
		return "HTTPS";
	case 252:
		return "AXFR";
	case 255:
		return "ANY";
	default:
		return "TYPE" + std::to_string(qtype);
	}
}

ApplicationProtocol Packet::classify_application(TransportProtocol transport, uint16_t src_port,
											 uint16_t dst_port, const uint8_t *payload,
											 std::size_t payload_len) {
	if (payload != nullptr && payload_len >= 4 && transport == TransportProtocol::TCP) {
		if (std::memcmp(payload, "GET ", 4) == 0 || std::memcmp(payload, "POST", 4) == 0 ||
			std::memcmp(payload, "HEAD", 4) == 0 || std::memcmp(payload, "PUT ", 4) == 0 ||
			std::memcmp(payload, "HTTP", 4) == 0) {
			return ApplicationProtocol::HTTP;
		}
		if ((src_port == 53 || dst_port == 53) && payload_len >= 12) {
			return ApplicationProtocol::DNS;
		}
		if (payload[0] == 0x16 && payload[1] == 0x03) {
			return ApplicationProtocol::HTTPS;
		}
	}

	const uint16_t port = src_port < dst_port ? src_port : dst_port;
	switch (port) {
	case 21:
		return transport == TransportProtocol::TCP ? ApplicationProtocol::FTP : ApplicationProtocol::UNKNOWN;
	case 22:
		return transport == TransportProtocol::TCP ? ApplicationProtocol::SSH : ApplicationProtocol::UNKNOWN;
	case 25:
		return transport == TransportProtocol::TCP ? ApplicationProtocol::SMTP : ApplicationProtocol::UNKNOWN;
	case 53:
		return transport == TransportProtocol::TCP ? ApplicationProtocol::DNS : ApplicationProtocol::UNKNOWN;
	case 80:
		return transport == TransportProtocol::TCP ? ApplicationProtocol::HTTP : ApplicationProtocol::UNKNOWN;
	case 443:
		return transport == TransportProtocol::TCP ? ApplicationProtocol::HTTPS : ApplicationProtocol::UNKNOWN;
	default:
		return ApplicationProtocol::UNKNOWN;
	}
}
