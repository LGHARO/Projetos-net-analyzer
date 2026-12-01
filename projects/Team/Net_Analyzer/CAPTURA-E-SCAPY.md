# Como a captura funciona (versão Python)

Resumo do caminho que um pacote percorre quando rodamos:

```bash
sudo .venv/bin/netanal capture -i wlp0s20f3 -c 100
```

```
placa de rede → kernel → Scapy (AsyncSniffer) → fila → thread consumidora
     → extract_packet_info → StatisticsCollector → tabelas na tela
```

## 1. Comando e verificações — `main.py`

- `check_capture_permissions()` exige root ou `CAP_NET_RAW`. Sem isso o kernel não deixa abrir um socket bruto.
- `validate_bpf_filter()` valida o filtro passado em `-f`.
- Monta um `CaptureConfig` (interface, filtro, quantidade, timeout), cria o `CaptureEngine` e inicia a captura dentro do `GracefulCapture`.

## 2. Produtor e consumidor — `capture.py`

São duas threads ligadas por uma fila (`Queue`, limite de 10.000 pacotes):

| Papel | Função | O que faz |
|---|---|---|
| Produtor | `AsyncSniffer` → `_enqueue_packet` | Só coloca o pacote na fila (`put_nowait`). Se a fila estiver cheia, descarta e conta em `_dropped_packets`. |
| Consumidor | `_process_packets` | Tira da fila (`get(timeout=0.1)`), interpreta e registra nas estatísticas. |

**Por que separar?** Se a captura parasse para analisar cada pacote, o buffer do kernel encheria e pacotes seriam perdidos.

## 3. Interpretação dos cabeçalhos — `analyzer.py`

`extract_packet_info` percorre as camadas que o Scapy já separou:

| Camada | Verificação | O que extrai |
|---|---|---|
| Enlace | `Ether` | MAC de origem e destino |
| Rede | `IP` (só IPv4) ou `ARP` | IPs. **Qualquer outra coisa retorna `None` e é descartada** |
| Transporte | `TCP` ou `UDP` | Portas |
| Aplicação | `identify_protocol()` | Deduz o protocolo **pela porta** (80 → HTTP, 443 → HTTPS, 53 → DNS) |

## 4. Estatísticas — `statistics.py`

`record_packet` atualiza, sob um `lock`:
- totais de pacotes e bytes;
- distribuição de protocolos;
- endpoints (base dos *top talkers*);
- conversas origem → destino;
- amostras de largura de banda.

## 5. Fim da captura

- `wait()` espera o sniffer terminar (por `-c` ou `-t`) e devolve as estatísticas.
- `GracefulCapture` trata o Ctrl+C para encerrar de forma limpa.
- `main.py` imprime o resumo, a tabela de protocolos e os top talkers.

---

# Para que serve o Scapy

O Scapy faz duas coisas no projeto. Todo o resto é código nosso.

### 1. Capturar
`AsyncSniffer(iface=..., filter=..., count=..., prn=...)`:
- abre um **socket bruto** no kernel (por isso precisa de root);
- aplica o **filtro BPF dentro do kernel**;
- roda numa **thread própria** e chama `prn` a cada pacote;
- para sozinho ao atingir `count` ou `timeout`.

### 2. Interpretar (dissecar)
Transforma bytes brutos (`a4 5e 60 ... 08 00 45 00 ...`) em camadas `Ether / IP / TCP / Raw`, permitindo escrever `packet[IP].src` em vez de calcular posições de bytes.

Também lê arquivos `.pcap` (`PcapReader`), usado pelos comandos `analyze`, `stats`, `export` e `chart`, e consegue **criar e enviar** pacotes.

### Vantagens e desvantagens

| Vantagem | Desvantagem |
|---|---|
| Código curto e legível | Lento: cada pacote vira um objeto Python |
| Reconhece centenas de protocolos | Não aguenta tráfego alto (Gbps) |
| Cria e envia pacotes | Esconde os detalhes dos bytes |

---

# Comparação com a versão C++

- Usa **libpcap** direto: `pcap_open_live` + `pcap_loop` com um callback por pacote.
- Interpreta os bytes **à mão**: pula 14 bytes do Ethernet, lê o EtherType e decodifica o cabeçalho IP em `src/packet/IP.cpp`.
- Sem fila: o callback grava direto nas estatísticas (protegidas por mutex), e outra thread desenha a TUI (FTXUI).
- **Já trata IPv6.**

> Python: o Scapy entrega o pacote pronto, e o desafio é a concorrência.
> C++: você interpreta os bytes, e o desafio é fazer isso de forma correta e rápida.

---

# Limitações conhecidas (código base)

1. **IPv6 é ignorado** (`analyzer.py`, `extract_packet_info`). Em redes com IPv6 global, a captura pode mostrar 0 pacotes. Para testar enquanto isso não é resolvido, use `-f "ip"`. Resolver isso é o **Desafio 1**.
2. **A fila não é esvaziada no fim**: `wait()` sinaliza a parada logo que o sniffer termina, e a thread consumidora sai sem processar o que ainda estava na fila.
3. **Protocolo de aplicação deduzido pela porta**: HTTP na porta 8080 aparece como "TCP".
