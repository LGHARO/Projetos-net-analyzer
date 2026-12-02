# Changelog

## Cores para os protocolos TCP, UDP e ICMP;

### Desafios concluídos

- [x] **Desafio 3: Codificar Protocolos por Cores na TUI** (Iniciante)

### Adicionado

- Parser de protocolo ou application para cores: Na `view.cpp` foi adicionado a função `proto_to_color` na classe `View`, tal função recebe uma string com um campo protocolo ou application e retorna uma constante `Color` do `ftxui`.
- Em `render_application`, `render_transport` e `render_packets` foi adicionado um loop que passa pelos linhas fornecidas pelo `data` e retira uma coluna que representa ou o protocolo ou a aplicação. Com esta informação, a linha da informação extraida recebe a uma cor de acordo com o retorno da função `proto_to_color`.

### Alterado

---

## Log de consultas DNS

### Desafios concluídos

- [x] **Desafio 5: Log de Consultas DNS** (Intermediário)

### Adicionado

- Parser da question section DNS (`Packet::parse_dns()`): percorre os labels prefixados pelo tamanho a partir do byte 12 e monta o FQDN, além de ler o `QTYPE` e o bit `QR` (consulta/resposta). Suporta DNS sobre UDP e sobre TCP (prefixo de 2 bytes).
- Novos campos em `Packet`: `dns_query`, `dns_qtype`, `dns_response` e `timestamp` (vindo de `pcap_pkthdr::ts`, então vale também no `--offline`).
- TUI: coluna `DNS query` na tabela de pacotes (`Q`/`R`, tipo e nome) e painel `DNS queries (N)` com as consultas mais recentes e seus horários.
- Export CSV: seção `dns_queries` (`time,client,server,qtype,query`).
- Export JSON: array `dns_queries`.

### Segurança

- O payload é tratado como hostil: toda leitura é limitada por `min(payload_len, payload_caplen)`, onde `payload_caplen` vem de `header->caplen` (o `len` do cabeçalho UDP pode ser maior que o que foi capturado, ou falso).
- Pacotes malformados (label além do buffer, ponteiro de compressão na 1ª pergunta, nome > 255 bytes, `QDCOUNT` = 0) são descartados sem preencher `dns_query`.
- Bytes fora de `[A-Za-z0-9-_*]` nos labels são escapados como `\xHH`, para que sequências de escape de terminal, aspas ou `.` dentro de um label não quebrem a TUI ou os exports.
- O log guarda no máximo 10.000 consultas (as mais antigas são descartadas), para que um túnel DNS não esgote a memória.

### Alterado

- `include/packet/packet.hpp` / `src/packet/packet.cpp`: campos DNS, `parse_dns()` e `dns_qtype_to_str()`.
- `src/capture/pcapCapture.cpp`: `got_packet()` repassa o tamanho capturado do payload e o timestamp do pcap.
- `include/stats/protocolStats.hpp` / `src/stats/protocolStats.cpp`: `DnsLogEntry`, `dns_log`, `update_dns_log()`, coluna nova em `update_packets()` e exports.
- `src/TUI/view.cpp`: `render_dns_log()`.
- `main.cpp`: chama `stats.update_dns_log()` no loop da UI e após o modo offline.

### Limitação conhecida

- Só a primeira pergunta é extraída (na prática `QDCOUNT` é sempre 1). Mensagens DNS sobre TCP divididas em vários segmentos não são remontadas.

---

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

---

## 02/12/2026 — Remontagem de Fluxo TCP

### Desafios concluídos

- [x] **Desafio 4: Remontagem de Fluxo TCP** (Intermediário)

### Adicionado

- Nova classe `StreamTable`, com tabelas separadas para os sentidos de uma conexão TCP.
- Remontagem baseada no número de sequência TCP, em vez da ordem de chegada dos pacotes.
- Suporte a segmentos fora de ordem, retransmissões e áreas sobrepostas.
- Reconhecimento de sequências de 32 bits com wraparound.
- Limites de memória para o tamanho máximo do fluxo e quantidade de segmentos armazenados.
- Arquivos de teste focados em ordem direta, ordem inversa, retransmissão e SYN em `tests/test_stream_table.cpp`.

### Alterado

- `include/packet/IP.hpp` / `src/packet/IP.cpp`: `IPv4` e `IPv6` agora expõem `tcp_sequence` e `tcp_flags`.
- `include/tcp/StreamTable.hpp` / `src/tcp/StreamTable.cpp`: armazenamento próprio dos bytes dos segmentos e reconstrução do conteúdo contíguo.
- `include/packet/packet.hpp` / `src/packet/packet.cpp`: adicionada classificação reutilizável de conteúdo remontado HTTP, HTTPS, DNS e protocolos conhecidos por porta.
- `include/capture/pcapCapture.hpp` / `src/capture/pcapCapture.cpp`: cada segmento TCP IPv4 ou IPv6 é inserido na tabela de fluxos antes da atualização das estatísticas.
- `CMakeLists.txt`: inclui os arquivos da nova classe e registra o executável `test_stream_table`.

### Comportamento

- Quando o buffer contíguo recebe novos bytes, ele é analisado novamente para identificar o protocolo de aplicação.
- Retransmissões não substituem bytes já conhecidos; os primeiros dados recebidos para uma posição são preservados.
- Fluxos são removidos ao receber TCP RST ou FIN.
- Pacotes truncados são limitados ao tamanho realmente disponível no buffer do libpcap.

---

## 02/12/2026 — Hex Dump do Payload

### Desafios concluídos

- [x] **Desafio 7: Hex Dump do Payload do Pacote** (Avançado)

### Adicionado

- Painel de inspeção do payload na TUI, exibindo cada bloco de até 16 bytes em hexadecimal e em representação ASCII.
- Seleção de pacotes pela tabela por clique do mouse ou pelas teclas direcionais.
- Destaque da linha selecionada e persistência da seleção durante a atualização contínua da captura.
- Persistência do payload em `Packet::payload`, isolando a inspeção do buffer temporário do libpcap.
- Espelhamento dos payloads no snapshot de estatísticas para alinhar cada payload com sua linha na tabela de pacotes.

### Alterado

- `include/packet/packet.hpp`: acrescentado `std::vector<uint8_t> payload`; o construtor copia somente os bytes efetivamente capturados, limitado por `payload_len` e `payload_caplen`.
- `include/stats/protocolStats.hpp` / `src/stats/protocolStats.cpp`: `StatsSnapshot::packet_payloads` passa a receber os payloads de cada pacote.
- `include/TUI/view.hpp` / `src/TUI/view.cpp`: adicionados `select_packet()`, estado persistente da seleção e `render_hex_dump()`.
- `src/TUI/view.cpp`: o painel direito agora contém a tabela de pacotes e o hex dump empilhados.
- `main.cpp`: mouse e teclas `ArrowUp`/`ArrowDown` atualizam o pacote selecionado e preservam seu payload.
