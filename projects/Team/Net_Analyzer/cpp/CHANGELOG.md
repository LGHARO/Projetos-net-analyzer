# Changelog

## Pacotes por segundo (PPS)

### Adicionado

- Cálculo de pacotes por segundo na captura ao vivo, feito junto com o de banda em `Stats::update_bandwidth()`: a cada ~1s, `pps = (total_p - last_p) / elapsed`.
- TUI: linha `Packets/s: <atual> / max: <pico>` abaixo da linha de Bandwidth.
- Export CSV: a seção de histórico ganha a coluna `packets_per_sec` (`time,bandwidth,packets_per_sec`).
- Export JSON: `summary` ganha `packets_per_sec` e `max_packets_per_sec`.

### Alterado

- `include/stats/protocolStats.hpp`: `BandwidthPoint` ganha `packets_per_sec`; `StatsSnapshot` ganha `pps`/`max_pps`; `Stats` ganha `last_p`.
- `src/stats/protocolStats.cpp`: `update_bandwidth()` calcula o PPS e o grava em `bandwidth_history`; `export_csv()`/`export_json()` incluem os novos campos.
- `src/TUI/view.cpp`: `render_bandwidth` exibe o PPS.

### Limitação conhecida

- O cálculo usa o relógio real (`steady_clock`), então só faz sentido na captura ao vivo. No modo `--offline` o arquivo é lido de uma vez e o PPS não reflete o tráfego real. Para isso seria preciso contar pelo timestamp do pacote (`header->ts`).

---


## 30/11/2026

### Desafios concluídos

- [x] **Desafio 1: Detalhamento de Tipos ICMP** (Iniciante)

### Adicionado

- Classificação de mensagens ICMP/ICMPv6 pelo campo `type`, exibida na tabela "Application protocols":

  | Categoria            | ICMPv4  | ICMPv6    |
  | -------------------- | ------- | --------- |
  | `ICMP Echo Req`      | 8       | 128       |
  | `ICMP Echo Reply`    | 0       | 129       |
  | `ICMP Unreachable`   | 3       | 1         |
  | `ICMP Time Exceeded` | 11      | 3         |
  | `ICMPv6 Neighbor Disc` | -     | 133–137   |
  | `ICMP Other`         | demais  | demais    |

### Alterado

- `include/packet/IP.hpp`: campos `icmp_type`/`icmp_code` e getters em `IP_class`.
- `src/packet/IP.cpp`: `IPv4::handle_icmp()` e `IPv6::handle_icmpv6()` leem `type`/`code` do cabeçalho; ICMPv4 passa a calcular `payload_len`.
- `include/packet/packet.hpp`: novos valores `ICMP_*` em `ApplicationProtocol`; `Packet` recebe `icmp_type`/`icmp_code` (parâmetros opcionais).
- `src/packet/packet.cpp`: novo `classify_icmp()`, chamado no início de `get_application_protocol()`.
- `src/capture/pcapCapture.cpp`: `got_packet()` repassa `icmp_type`/`icmp_code` ao `Packet`.
- `src/stats/protocolStats.cpp`: nomes dos novos tipos em `app_to_str()`.

basicamente adicionamos a verificacao do campo de ICMP no fluxo de parsing dos dados do packet 
