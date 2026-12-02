#include "../../include/tcp/StreamTable.hpp"
#include <algorithm>
#include <cstring>
#include <netinet/tcp.h>

bool StreamKey::operator<(const StreamKey &other) const {
	if (ip_version != other.ip_version) return ip_version < other.ip_version;
	if (first_ip != other.first_ip) return first_ip < other.first_ip;
	if (second_ip != other.second_ip) return second_ip < other.second_ip;
	if (first_port != other.first_port) return first_port < other.first_port;
	return second_port < other.second_port;
}

StreamTable::StreamTable(std::size_t max_stream_bytes, std::size_t max_segments)
	: max_stream_bytes(max_stream_bytes), max_segments(max_segments) {}

StreamKey StreamTable::make_key(IPVersion version, const std::string &src_ip,
								const std::string &dst_ip, uint16_t src_port,
								uint16_t dst_port) const {
	StreamKey key{version, src_ip, dst_ip, src_port, dst_port,};
	const bool reverse = src_ip > dst_ip || (src_ip == dst_ip && src_port > dst_port);
	if (reverse) {
		key.first_ip = dst_ip;
		key.second_ip = src_ip;
		key.first_port = dst_port;
		key.second_port = src_port;
	}
	return key;
}

StreamTable::Direction &StreamTable::direction_for(Stream &stream, const StreamKey &key,
										  const std::string &src_ip, uint16_t src_port) {
	const bool is_forward = src_ip == key.first_ip && src_port == key.first_port;
	return is_forward ? stream.forward : stream.reverse;
}

StreamTable::Result StreamTable::insert_segment(Direction &direction, uint32_t sequence,
												 uint8_t tcp_flags, const uint8_t *payload,
												 std::size_t payload_len) {
	const bool syn = (tcp_flags & TH_SYN) != 0;
	const uint32_t payload_sequence = syn ? sequence + 1U : sequence;

	if (!direction.initialized) {
		direction.initialized = true;
		direction.base_sequence = payload_sequence;
		direction.contiguous_end = 0;
		direction.next_offset = 0;
	}

	if (payload_len == 0) {
		rebuild_contiguous(direction);
		return {direction.contiguous, direction.contiguous_end > 0 &&
						 direction.contiguous.size() == static_cast<std::size_t>(direction.contiguous_end)};
	}

	const uint32_t relative = payload_sequence - direction.base_sequence;
	if (relative >= (1U << 31)) {
		// Packet belongs to an older side of the sequence space; ignore it.
		rebuild_contiguous(direction);
		return {direction.contiguous, false};
	}
	const int64_t offset = relative;

	if (static_cast<uint64_t>(offset) + payload_len > max_stream_bytes) {
		payload_len = static_cast<std::size_t>(static_cast<int64_t>(max_stream_bytes) - offset);
	}
	if (payload_len == 0) {
		return {direction.contiguous, false};
	}

	const int64_t end = offset + static_cast<int64_t>(payload_len);
	for (int64_t pos = offset; pos < end;) {
		bool covered = false;
		auto found = direction.segments.upper_bound(pos);
		if (found != direction.segments.begin()) {
			--found;
			covered = found->first <= pos && pos < found->first + static_cast<int64_t>(found->second.size());
		}
		if (covered) {
			++pos;
			continue;
		}

		const int64_t start = pos;
		std::vector<uint8_t> chunk;
		while (pos < end) {
			covered = false;
			found = direction.segments.upper_bound(pos);
			if (found != direction.segments.begin()) {
				--found;
				covered = found->first <= pos && pos < found->first + static_cast<int64_t>(found->second.size());
			}
			if (covered) break;
			chunk.push_back(payload[static_cast<std::size_t>(pos - offset)]);
			++pos;
		}
		if (!chunk.empty() && direction.segments.size() < max_segments) {
			direction.segments.emplace(start, std::move(chunk));
		}
	}

	rebuild_contiguous(direction);
	const bool gap_filled = static_cast<std::size_t>(direction.contiguous_end) == direction.contiguous.size();
	return {direction.contiguous, gap_filled};
}

void StreamTable::rebuild_contiguous(Direction &direction) {
	if (!direction.initialized) return;
	std::vector<uint8_t> result;
	int64_t end = 0;
	for (const auto &[offset, bytes] : direction.segments) {
		if (offset < 0) continue;
		if (offset > end) break;
		const int64_t segment_end = offset + static_cast<int64_t>(bytes.size());
		if (segment_end <= end) continue;
		if (offset < end) {
			const std::size_t overlap = static_cast<std::size_t>(end - offset);
			result.insert(result.end(), bytes.begin() + static_cast<std::ptrdiff_t>(overlap), bytes.end());
		} else {
			result.insert(result.end(), bytes.begin(), bytes.end());
		}
		end = segment_end;
	}
	direction.contiguous = std::move(result);
	direction.contiguous_end = end;
	direction.next_offset = end;
}

StreamTable::Result StreamTable::insert(IPVersion version, const std::string &src_ip,
									   const std::string &dst_ip, uint16_t src_port,
									   uint16_t dst_port, uint32_t sequence,
									   uint8_t tcp_flags, const uint8_t *payload,
									   std::size_t payload_len) {
	std::lock_guard<std::mutex> lock(mtx);
	const StreamKey key = make_key(version, src_ip, dst_ip, src_port, dst_port);
	Stream &stream = streams[key];
	Direction &direction = direction_for(stream, key, src_ip, src_port);
	return insert_segment(direction, sequence, tcp_flags, payload, payload_len);
}

void StreamTable::erase(IPVersion version, const std::string &src_ip, const std::string &dst_ip,
						uint16_t src_port, uint16_t dst_port) {
	std::lock_guard<std::mutex> lock(mtx);
	streams.erase(make_key(version, src_ip, dst_ip, src_port, dst_port));
}
