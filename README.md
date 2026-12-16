# PicoAdBlocker

Bloqueador de anúncios por DNS para o Raspberry Pi Pico 2 W, com as listas
[HaGeZi](https://github.com/hagezi/dns-blocklists).

A placa é autónoma: descarrega a lista da HaGeZi por HTTPS ao arrancar e
depois uma vez por dia, guarda-a na flash e responde ao DNS da tua rede.
Não precisa do PC depois de instalada.

## Estado

| Fase | O quê | Estado |
|---|---|---|
| 1 | Formato da lista, pesquisa em C | feito |
| 2 | Pico 2 W: Wi-Fi, DHCP | por confirmar na placa |
| 3 | DNS a partir da flash, pausa, últimos bloqueados, botão | por confirmar na placa |
| 4 | Lista descarregada pela placa, página de estado | por confirmar na placa |

## Instalar no Pico 2 W

O firmware compila-se no teu PC, porque leva a password do Wi-Fi.
Precisas do [Pico SDK](https://github.com/raspberrypi/pico-sdk) 2.3.1
(com os submódulos `cyw43-driver`, `lwip`, `mbedtls` e `tinyusb`) e do
`arm-none-eabi-gcc`.

1. Copia `firmware/src/secrets.example.h` para `firmware/src/secrets.h`
   e preenche a rede, a password e o país. O ficheiro está no
   `.gitignore`, por isso nunca vai para o GitHub. Um valor fora das
   regras (password com menos de 8 caracteres, país sem duas letras) faz
   parar a compilação.
2. Escolhe a lista em `firmware/src/config.h`: PRO (por omissão) ou PRO
   mini.
3. Compila:
   ```
   cmake -S firmware -B build/firmware -G Ninja -DPICO_SDK_PATH=/caminho/pico-sdk
   ninja -C build/firmware
   ```
4. Liga o Pico ao USB com o botão **BOOTSEL** carregado e copia
   `build/firmware/picoadblocker.uf2` para a unidade que aparece.

A placa liga-se por WPA2 (ou a uma rede aberta). Um router só com WPA3
precisa do modo misto WPA2/WPA3.

Dá ao Pico um IP fixo no router (reserva de DHCP, nome `picoadblocker`)
e põe esse IP como servidor de DNS no DHCP do router, ou só nos aparelhos
que queres proteger. O Pico pergunta ao router tudo o que não bloqueia.

O Pico só fala IPv4. Se o router anunciar também um servidor de DNS por
IPv6 (RDNSS ou DHCPv6), os aparelhos podem usá-lo em vez do Pico, e aí
nada é bloqueado. Desliga esse anúncio no router, ou o IPv6 na rede
local.

## A lista

A placa descarrega a lista de `raw.githubusercontent.com` ao arrancar,
depois a cada 24 horas, e 10 minutos depois de uma falha (depois de um
corte de luz a placa costuma ligar-se antes de o router ter internet).
O certificado é verificado com as raízes que vêm no firmware (a cadeia,
o nome do servidor e o uso do certificado); as datas não, porque a placa
não tem relógio.

A flash guarda duas cópias da lista. Uma atualização reconstrói a cópia
que não está em uso: apaga os setores dela, um de cada vez (menos de um
minuto, sem parar o DNS), descarrega a lista uma vez (4,8 MB) e grava
cada nome no seu setor à medida que chega. No fim confirma o CRC de
todos os setores e grava o cabeçalho da cópia nova, que a torna a cópia
em uso. Até lá, e depois de uma falha ou de um corte de luz, a cópia
antiga continua a bloquear.

Uma nova tentativa só volta a apagar os setores que entretanto foram
escritos, por isso tentativas sem internet não gastam a flash. Cada setor
é apagado uma vez a cada duas atualizações.

Numa placa nova não bloqueia nada até a primeira atualização acabar
(cerca de um minuto). O mesmo acontece uma vez se uma versão nova do
firmware mudar o formato ou o lugar da lista na flash.

## Usar

**Página de estado:** abre `http://192.168.1.50/` (o IP da placa). É
texto simples, só de leitura, e mostra a versão, o tempo ligado, a
pausa, a lista (versão, domínios e setores válidos), a última atualização e a
próxima, os contadores de DNS, o Wi-Fi, quanto da pilha (4 KiB) já foi
usado e os últimos domínios bloqueados.
Só responde pelo IP: aberta por um nome, pede para usares o IP (isto
fecha a porta a páginas de fora que apontem um nome para a placa).

**Botão BOOTSEL:** carregar pausa o bloqueio 15 minutos; carregar outra
vez retoma.

**LED:** aceso, a proteger; a piscar devagar, em pausa; a piscar
depressa, sem rede.

Para testar o bloqueio:

```
dig @192.168.1.50 app-measurement.com      # está na lista: NXDOMAIN
dig @192.168.1.50 +tcp github.com          # por TCP: a resposta do router
dig @192.168.1.50 +tcp +keepopen github.com A github.com AAAA
                                           # duas perguntas, uma ligação
```

Por TCP a placa atende um cliente de cada vez e responde, por ordem, a
todas as perguntas que ele enviar na mesma ligação (o glibc manda A e
AAAA juntas). Fecha a ligação quando o cliente a fecha, ou 2 segundos
depois da última resposta. Os clientes só usam TCP depois de uma
resposta UDP truncada.

A pausa, os contadores e os últimos bloqueados apagam-se ao reiniciar; a
lista não.

## Formato da lista

Os detalhes estão em [`common/list_format.h`](common/list_format.h) e
[`common/list_build.h`](common/list_build.h).

- **Na flash** (4 MiB): o firmware (até 756 KiB) e duas cópias de
  1,6 MiB, cada uma com um setor de cabeçalho e 416 setores de dados de
  4 KiB. O último setor fica livre: a gravação de um UF2 apaga-o (errata
  RP2350-E10). Os 24 bits de cima do hash
  de um domínio escolhem o setor; o setor guarda os 40 bits de baixo, em
  5 bytes, pela ordem da lista, e uma pesquisa lê-os todos. Cabem 819
  domínios por setor; se a lista crescer tanto que um setor encha, os
  domínios a mais ficam de fora e a página diz quantos. O cabeçalho tem,
  para cada setor, quantos domínios e um CRC-32; um setor com o CRC
  errado fica fora das pesquisas.
- **Hash:** FNV-1a 64 lendo o nome da direita para a esquerda, com o
  finalizador do MurmurHash3. Uma só passagem pelo nome dá os hashes de
  todos os domínios-pai.
- **Linhas aceites:** um domínio por linha, com dois ou mais rótulos de
  `a-z 0-9 - _`; o resto (comentários, linhas com mais de 255 bytes,
  nomes mal formados) é ignorado.

Com a lista de 15 de dezembro de 2026:

| Lista | Domínios | Média por setor | Setor mais cheio |
|---|---|---|---|
| PRO | 238 408 | 573 / 819 | 643 / 819 |

## No PC

```
make test                     # testes (Python + C, com sanitizers)
make fuzz                     # fuzzers (precisa de clang), por exemplo:
build/fuzz_build -max_total_time=60
```

Os testes comparam o construtor da placa
([`list_build.c`](common/list_build.c)) com uma versão em Python
([`tests/reference.py`](tests/reference.py)), byte a byte, com a lista
cortada em pedaços de vários tamanhos, como a rede a entrega.

## Estrutura

```
common/      a lista: construção, verificação e pesquisa (C, sem SDK)
firmware/    projeto Pico SDK para o Pico 2 W
tests/       testes e fuzzers
```

## Licença

GPL-3.0 (ver [`LICENSE`](LICENSE)), a mesma das listas
[HaGeZi](https://github.com/hagezi/dns-blocklists) que a placa
descarrega.
