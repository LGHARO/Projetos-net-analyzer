#ifndef PACKET_HPP
#define PACKET_HPP
#include <cstdint>
#include <string>
#include <utility>
enum IPVersion {
	v4,
	v6,
};

enum class TransportProtocol {
	TCP = 1,
	UDP = 2,
	ICMP = 3,
	ICMP6 = 4,
	IGMP = 5,
	UNKNOWN = -1,
};

enum class ApplicationProtocol {
	HTTP,
	HTTPS,
	DNS,
	FTP,
	SSH,
	SMTP,
	QUIC,
	NTP,

	/*
	 * Mensagens ICMP/ICMPv6 classificadas pelo campo `type`.
	 * ICMP não tem portas, então em vez de "protocolo de aplicação"
	 * guardamos aqui o TIPO da mensagem; assim ele aparece na tabela
	 * "Application protocols" da TUI sem precisar de painel novo.
	 */
	ICMP_ECHO_REQUEST,	// ping enviado          (v4: type 8,  v6: type 128)
	ICMP_ECHO_REPLY,	// resposta do ping      (v4: type 0,  v6: type 129)
	ICMP_UNREACHABLE,	// destino inacessível   (v4: type 3,  v6: type 1)
	ICMP_TIME_EXCEEDED, // TTL zerou: traceroute (v4: type 11, v6: type 3)
	ICMP_NEIGHBOR_DISC, // só IPv6: NDP, o "ARP" do IPv6 (types 133-137)
	ICMP_OTHER,			// qualquer outro tipo ICMP

	UNKNOWN,
};

struct Packet {
	IPVersion ip_version;
	TransportProtocol transport_protocol;
	ApplicationProtocol application_protocol;
	// src address
	std::string src;
	// dest address
	std::string dst;
	uint16_t src_port;
	uint16_t dst_port;

	uint32_t total_len;
	uint16_t payload_len;

	const uint8_t *payload_ptr;

	/* type/code do ICMP (0 para pacotes não-ICMP); usados por get_application_protocol() */
	uint8_t icmp_type;
	uint8_t icmp_code;

	Packet(IPVersion version, TransportProtocol protocol, std::string src, std::string dst, uint16_t src_port,
		   uint16_t dst_port, uint32_t total_len, uint16_t payload, const uint8_t *payload_ptr, uint8_t icmp_type = 0,
		   uint8_t icmp_code = 0)
		: ip_version(version), transport_protocol(protocol), src(std::move(src)), dst(std::move(dst)),
		  src_port(src_port), dst_port(dst_port), total_len(total_len), payload_len(payload), payload_ptr(payload_ptr),
		  icmp_type(icmp_type), icmp_code(icmp_code) {
		application_protocol = get_application_protocol();
		this->payload_ptr = nullptr;
	}

  private:
	ApplicationProtocol get_application_protocol();
	ApplicationProtocol classify_icmp() const;
};
#endif // PACKET_HPP
