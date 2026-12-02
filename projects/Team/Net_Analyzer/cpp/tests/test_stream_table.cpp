#include "../include/tcp/StreamTable.hpp"
#include <cassert>
#include <cstring>
#include <netinet/tcp.h>

int main() {
	StreamTable streams;

	const uint8_t get[] = {'G', 'E', 'T', ' '};
	auto first = streams.insert(v4, "10.0.0.1", "10.0.0.2", 12345, 80, 1000, 0, get, 4);
	assert(first.bytes == std::vector<uint8_t>{'G', 'E', 'T', ' '});

	const uint8_t second[] = {'/', ' ', 'H', 'T', 'T', 'P'};
	auto reassembled = streams.insert(v4, "10.0.0.1", "10.0.0.2", 12345, 80, 1004, 0, second, 6);
	assert(reassembled.bytes.size() == 10);
	assert(std::memcmp(reassembled.bytes.data(), "GET / HTTP", 10) == 0);

	StreamTable out_of_order;
	const uint8_t tail[] = {'l', 'l', 'o'};
	const uint8_t head[] = {'h', 'e', 'l'};
	auto gap = out_of_order.insert(v4, "10.0.0.1", "10.0.0.2", 2000, 80, 1203, 0, tail, 3);
	assert(gap.bytes.empty());
	gap = out_of_order.insert(v4, "10.0.0.1", "10.0.0.2", 2000, 80, 1200, 0, head, 3);
	assert(gap.bytes == std::vector<uint8_t>{'h', 'e', 'l', 'l', 'o'});

	StreamTable retransmission;
	const uint8_t abc[] = {'a', 'b', 'c'};
	const uint8_t bc[] = {'b', 'c'};
	retransmission.insert(v4, "10.0.0.1", "10.0.0.2", 3000, 80, 500, 0, abc, 3);
	auto retransmitted = retransmission.insert(v4, "10.0.0.1", "10.0.0.2", 3000, 80, 501, 0, bc, 2);
	assert(retransmitted.bytes == std::vector<uint8_t>{'a', 'b', 'c'});

	StreamTable syn_stream;
	const uint8_t payload[] = {'O', 'K'};
	auto syn = syn_stream.insert(v4, "10.0.0.1", "10.0.0.2", 4000, 80, 0xfffffff0U, TH_SYN, payload, 2);
	assert(syn.bytes == std::vector<uint8_t>{'O', 'K'});

	return 0;
}
