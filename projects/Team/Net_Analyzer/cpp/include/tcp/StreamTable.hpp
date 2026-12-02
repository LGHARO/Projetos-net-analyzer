#ifndef STREAM_TABLE_HPP
#define STREAM_TABLE_HPP

#include "../packet/packet.hpp"
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct TcpSegment {
	uint32_t sequence;
	std::vector<uint8_t> payload;
};

struct StreamKey {
	IPVersion ip_version;
	std::string first_ip;
	std::string second_ip;
	uint16_t first_port;
	uint16_t second_port;

	bool operator<(const StreamKey &other) const;
};

class StreamTable {
  public:
	struct Result {
		std::vector<uint8_t> bytes;
		bool gap_filled = false;
	};

	StreamTable(std::size_t max_stream_bytes = 16 * 1024 * 1024,
				std::size_t max_segments = 4096);

	Result insert(IPVersion version, const std::string &src_ip, const std::string &dst_ip,
				  uint16_t src_port, uint16_t dst_port, uint32_t sequence,
				  uint8_t tcp_flags, const uint8_t *payload, std::size_t payload_len);

	void erase(IPVersion version, const std::string &src_ip, const std::string &dst_ip,
			   uint16_t src_port, uint16_t dst_port);

  private:
	struct Direction {
		bool initialized = false;
		uint32_t base_sequence = 0;
		std::map<int64_t, std::vector<uint8_t>> segments;
		std::vector<uint8_t> contiguous;
		int64_t contiguous_end = 0;
		int64_t next_offset = 0;
	};

	struct Stream {
		Direction forward;
		Direction reverse;
	};

	std::map<StreamKey, Stream> streams;
	std::mutex mtx;
	std::size_t max_stream_bytes;
	std::size_t max_segments;

	StreamKey make_key(IPVersion version, const std::string &src_ip, const std::string &dst_ip,
					   uint16_t src_port, uint16_t dst_port) const;
	Direction &direction_for(Stream &stream, const StreamKey &key,
							const std::string &src_ip, uint16_t src_port);

	Result insert_segment(Direction &direction, uint32_t sequence, uint8_t tcp_flags,
						  const uint8_t *payload, std::size_t payload_len);
	void rebuild_contiguous(Direction &direction);
};

#endif // STREAM_TABLE_HPP
