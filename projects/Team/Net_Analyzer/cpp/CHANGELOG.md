# Changelog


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
