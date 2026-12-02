#include "../../include/TUI/view.hpp"
#include "ftxui/dom/table.hpp"

using namespace ftxui;

ftxui::Element View::render(const StatsSnapshot &data, const std::string &interface, const std::string &filter,
							bool capture_finished, std::chrono::seconds timer) {
	auto header = render_header(data, interface, filter);

	auto transport_section = hbox({
								 render_transport(data) | flex,
								 separator(),
								 render_application(data) | flex,
								 separator(),
								 render_pairs(data) | flex,
							 }) |
							 border;

	auto ip_section = hbox({vbox({
							render_ip(data) | border | size(HEIGHT, LESS_THAN, 10) | frame | vscroll_indicator,
							render_dns_log(data) | border | flex,
						}),
							render_bandwidth(data) | border | flex});

	auto left_panel = vbox({
						  transport_section,
						  separator(),
						  ip_section
					  }) |
					  flex_grow;

	auto right_panel = vbox({
						  render_packets(data) | border | flex,
						  render_hex_dump(data) | border | size(HEIGHT, LESS_THAN, 14) | frame | vscroll_indicator,
					  }) |
					  size(WIDTH, EQUAL, 180);

	auto body = hbox({
					left_panel,
					separator(),
					right_panel,
				}) |
				flex;

	auto footer = render_footer(capture_finished, timer);

	return vbox({
		header,
		separator(),
		body,
		separator(),
		footer,
	});
}
/**
 * @brief Renders top header section.
 *
 * Displays:
 *  - Application title
 *  - Active interface
 *  - Active filter
 *  - Traffic summary
 */





ftxui::Element View::render_header(const StatsSnapshot &data, const std::string &interface, const std::string &filter) {
	return hbox({
			   vbox({
				   text("Network Traffic Analyzer") | bold,
				   text("Interface: " + interface),
				   text("Filter: " + filter),
			   }) | flex,
			   separator(),
			   render_stats(data) | flex,
		   }) |
		   border;
}

ftxui::Element View::render_stats(const StatsSnapshot &data) {
	return vbox({text("=== Traffic summary ===") | bold, text("Total packets: " + std::to_string(data.total_p)),
				 text(std::format("Total bytes  : {:.2f} MB", data.total_b / (1024.0 * 1024.0)))}) |
		   flex;
}

ftxui::Element View::render_footer(bool capture_finished, std::chrono::seconds timer) {
	return Element({capture_finished
						? text("Capture finished (" + std::format("{}", timer) + "). Press 'q' or Esc to exit.") |
							  bold | color(Color::Yellow) | center
						: text("time: " + std::format("{}", timer) + ". Press 'q' or Esc to exit.") | center |
							  size(HEIGHT, EQUAL, 1)});
}
ftxui::Element View::render_transport(const StatsSnapshot &data) {
	Table table(data.transport_rows);
	table.SelectAll().Border(LIGHT);

	for (int i=1; i<data.transport_rows.size();i++) {
		table.SelectRow(i).Decorate(color(proto_to_color(data.transport_rows[i][0])));
	}

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	

	return vbox({text("=== Transport protocols === ") | bold, table.Render()}) | flex;
}
ftxui::Element View::render_application(const StatsSnapshot &data) {
	Table table(data.app_rows);
	table.SelectAll().Border(LIGHT);
	
	for (int i=1; i<data.app_rows.size();i++) {
		table.SelectRow(i).Decorate(color(proto_to_color(data.app_rows[i][0])));
	}

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== Application protocols ===") | bold, table.Render()}) | flex;
}
ftxui::Element View::render_ip(const StatsSnapshot &data) {

	Table table(data.rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== Top IP addresses ===") | bold,

				 table.Render()}) |
		   flex;
}
ftxui::Element View::render_pairs(const StatsSnapshot &data) {
	Table table(data.pairs_rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== Top communication pairs ===") | bold, table.Render()}) | flex;
}
/**
 * @brief Renders bandwidth graph.
 *
 * Displays last 50 samples.
 * Scales dynamically based on max bandwidth.
 */

ftxui::Element View::render_bandwidth(const StatsSnapshot &data) {

	GraphFunction fn = [data](int width, int height) {
		std::vector<int> output(width, 0);

		if (data.bandwidth_history.size() < 2) {
			return output;
		}

		const size_t n = data.bandwidth_history.size();
		const size_t start = n > 50 ? n - 50 : 0;

		double max_bw = 1.0;
		for (size_t i = start; i < n; ++i) {
			max_bw = std::max(max_bw, data.bandwidth_history[i].bytes_per_sec);
		}

		for (int x = 0; x < width; ++x) {
			const double t = static_cast<double>(x) / static_cast<double>(width - 1);

			const double idx_f = static_cast<double>(start) + t * static_cast<double>(n - start - 1);
			const size_t i0 = static_cast<size_t>(idx_f);
			const size_t i1 = std::min(i0 + 1, n - 1);

			const double frac = idx_f - static_cast<double>(i0);
			const double bw = data.bandwidth_history[i0].bytes_per_sec * (1.0 - frac) +
							  data.bandwidth_history[i1].bytes_per_sec * frac;

			const double v = bw / max_bw;
			output[x] = static_cast<int>(v * static_cast<double>(height - 1));
		}

		return output;
	};
	return vbox({
		text(std::format(" Bandwidth: {:.2f} KB / max: {:.2f} KB", data.bandwidth, data.max_bandwidth)) | bold,
		text(std::format(" Packets/s: {:.0f} / max: {:.0f}", data.pps, data.max_pps)) | bold,
		graph(fn) | size(HEIGHT, EQUAL, 20) | size(WIDTH, EQUAL, 60) | border | color(Color::Green),
	});
}



ftxui::Element View::render_packets(const StatsSnapshot &data) {
	Table table(data.packets_rows);
	table.SelectAll().Border(LIGHT);
	

	cell_boxes.resize(data.packets_rows.size());

    for (int i = 1; i < data.packets_rows.size(); i++) {
        table.SelectRow(i).Decorate(
            color(proto_to_color(data.packets_rows[i][1]))
        );

        if (hovered_row == i || selected_row == i) {
            table.SelectRow(i).Decorate(inverted);
        }

        cell_boxes[i].resize(data.packets_rows[i].size());

        for (int j = 0; j < data.packets_rows[i].size(); j++) {
            table.SelectCell(j, i).DecorateCells(
                reflect(cell_boxes[i][j])
            );
        }
    }
	

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);
	return vbox({text("=== Packets ===") | bold,

				 table.Render() | flex}) |
		   flex;
}


ftxui::Color View::proto_to_color(const std::string proto) {
	if (
		proto == "TCP" |
		proto == "HTTP" |
		proto == "HTTPS" |
		proto == "FTP" |
		proto == "SSH" |
		proto == "SMTP"
	) {
		return Color::Blue;
	} else if (
		proto == "UDP" |
		proto == "DNS" |
		proto == "QUIC" |
		proto == "NTP"
	) {
		return Color::Green;
	} else if (
		proto == "ICMP" |
		proto == "IGMP"	|
		proto == "ICMP Echo Req" |
		proto == "ICMP Echo Reply" |
		proto == "ICMP Unreachable" |
		proto == "ICMP Time Exceeded" 		
	) {
		return Color::Yellow;
	} else if (
		proto == "ICMP6" |
		proto == "ICMPv6 Neighbor Disc"
	) {
		return Color::Yellow1;
	} else if (
		proto == "ICMP Other"
	) {
		return Color::Yellow2;
	} 
	else {
		return Color::Red;
	}
}
/**
 * @brief Renders the DNS query log (Desafio 5), most recent first.
 */
ftxui::Element View::render_dns_log(const StatsSnapshot &data) {
	auto title = text(std::format("=== DNS queries ({}) ===", data.dns_queries)) | bold;
	if (data.dns_rows.size() <= 1) {
		return vbox({title, text("no DNS queries captured yet") | dim});
	}

	Table table(data.dns_rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Border(DOUBLE);
	return vbox({title, table.Render() | frame | vscroll_indicator | flex});
}
/**
 * @brief Renders the hex dump panel (Desafio 6), most recent first.
 */
ftxui::Element View::render_hex_dump(const StatsSnapshot &data) {
	Elements rows;
	rows.push_back(text("=== Payload hex dump ===") | bold);
	if (!selected_packet) {
		rows.push_back(text("Select a packet to inspect its payload") | dim);
		return vbox(std::move(rows));
	}

	const auto &payload = selected_payload;

	if (payload.empty()) {
		rows.push_back(text("No application payload captured") | dim);
		return vbox(std::move(rows));
	}

	for (std::size_t offset = 0; offset < payload.size(); offset += 16) {
		std::string address = std::format("{:08x}", offset);
		std::string hex;
		std::string ascii;
		for (std::size_t i = 0; i < 16; ++i) {
			if (i == 8) hex += ' ';
			if (offset + i < payload.size()) {
				hex += std::format(" {:02x}", payload[offset + i]);
				const uint8_t byte = payload[offset + i];
				ascii += (byte >= 32 && byte <= 126) ? static_cast<char>(byte) : '.';
			} else {
				hex += "   ";
				ascii += ' ';
			}
		}
		rows.push_back(hbox({text(address) | dim, text(hex), text("  |" + ascii + "|")}));
	}
	return vbox(std::move(rows));
}

using namespace ftxui;

void View::select_packet(const StatsSnapshot &data, int row) {
	selected_row = row;
	const std::size_t index = row > 0 ? static_cast<std::size_t>(row - 1) : 0;
	if (row > 0 && index < data.packet_payloads.size()) {
		selected_payload = data.packet_payloads[index];
		selected_packet = true;
	}
}
