# PicoAdBlocker

Bloqueador de anúncios por DNS para o RP2350, com as listas
[HaGeZi](https://github.com/hagezi/dns-blocklists). Primeiro para o
Raspberry Pi Pico 2 W, depois para a Waveshare RP2350-POE-ETH.

A placa não trata a lista em texto. Uma vez por dia, o GitHub Actions
descarrega a lista, valida-a, calcula os hashes e arruma-os numa imagem de
2 MiB com exatamente o conteúdo da zona da lista na flash. A placa só
substitui, um a um, os setores que mudaram, e pesquisa-os no sítio.

## Estado

| Fase | O quê | Estado |
|---|---|---|
| 1 | Listas no GitHub: gerador, verificador, pesquisa em C, workflow diário | feito |
| 2 | Esqueleto no Pico 2 W: Wi-Fi, DHCP, página de estado | por confirmar na placa |
| 3 | DNS a partir da flash, regras locais, pausa, últimos bloqueados | por confirmar na placa |
| 4 | Atualização automática | |
| 5 | Acabamento | |

## Instalar no Pico 2 W

O firmware compila-se no teu PC, porque leva o nome e a password do Wi-Fi.
Precisas do [Pico SDK](https://github.com/raspberrypi/pico-sdk) 2.3.1 (com
os submódulos `cyw43-driver`, `lwip`, `mbedtls` e `tinyusb`) e do
`arm-none-eabi-gcc`.

1. Copia `firmware/src/wifi_secrets.example.h` para
   `firmware/src/wifi_secrets.h` e preenche a rede, a password e o país.
   Este ficheiro está no `.gitignore`, por isso nunca vai para o GitHub.
   Um valor fora das regras (password com menos de 8 caracteres, por
   exemplo) faz parar a compilação.
2. Compila:
   ```
   cmake -S firmware -B build/firmware -G Ninja -DPICO_SDK_PATH=/caminho/pico-sdk
   ninja -C build/firmware
   ```
3. Liga o Pico ao USB com o botão **BOOTSEL** carregado e copia
   `build/firmware/picoadblocker.uf2` para a unidade que aparece.

A placa liga-se por WPA2 (ou a uma rede aberta). Um router só com WPA3
precisa do modo misto WPA2/WPA3.

O LED pisca devagar enquanto a placa se liga à rede e fica aceso quando
está ligada. A página de estado fica em `http://<IP da placa>/`; o IP
aparece no router (nome `picoadblocker`) ou no registo da porta série USB.

O firmware usa a flash até 0x200000; a lista fica a partir daí (ver
[`firmware/src/flash_layout.h`](firmware/src/flash_layout.h)).

### Gravar a lista (até à fase 4)

Até a placa se atualizar sozinha, a lista grava-se uma vez com o
[picotool](https://github.com/raspberrypi/picotool), com o Pico em BOOTSEL:

```
picotool load pro.img -t bin -o 0x10200000
picotool reboot
```

O `pro.img` (ou `mini.img`) vem do GitHub Pages deste repositório, ou
faz-se no PC com `tools/build_list.py` a partir da lista da HaGeZi. Gravar
o firmware depois não apaga a lista. A página de estado mostra quantos
domínios e quantos setores válidos a placa encontrou ao arrancar.

### Usar

Dá ao Pico um IP fixo no router (reserva de DHCP) e põe esse IP como
servidor de DNS no DHCP do router, ou só nos aparelhos que queres
proteger. O Pico pergunta ao router tudo o que não bloqueia. Para testar
a partir de um PC:

```
dig @<IP do Pico> app-measurement.com      # está na lista: NXDOMAIN
dig @<IP do Pico> +tcp github.com          # por TCP: a resposta do router
```

A página tem os botões de pausa (5 min, 30 min, 1 h) e de desligar, e em
`/rules` as regras locais (bloquear ou permitir um domínio e os seus
subdomínios) e os últimos 50 nomes bloqueados. As regras e a pausa
apagam-se ao reiniciar, como no projeto do ESP32.

## Formato da lista

Os detalhes estão em [`common/list_format.h`](common/list_format.h).

- **Imagem** (`pro.img`, `mini.img`): 512 setores de 4 KiB. Os 9 bits de
  cima do hash de um domínio escolhem o setor; o setor guarda os 40 bits
  seguintes, ordenados, em 5 bytes. Cabem 816 domínios por setor.
- **Manifesto** (`pro.man`, `mini.man`, 16 448 bytes): versões, número de
  domínios e o SHA-256 de cada setor.
- **Hash:** FNV-1a 64 lendo o nome da direita para a esquerda, com o
  finalizador do MurmurHash3. Uma só passagem pelo nome dá os hashes de
  todos os domínios-pai.

Com as listas de 5 de dezembro de 2026:

| Lista | Domínios | Média por setor | Setor mais cheio |
|---|---|---|---|
| Mini | 118 980 | 232 | 277 / 816 |
| PRO | 234 808 | 459 | 525 / 816 |

## Publicação

O workflow [`lists.yml`](.github/workflows/lists.yml) corre todos os dias
às 04:17 UTC (e à mão, em *Actions > Lists > Run workflow*) e publica em:

```
https://neurozan.github.io/PicoAdBlocker/mini.img
https://neurozan.github.io/PicoAdBlocker/mini.man
https://neurozan.github.io/PicoAdBlocker/pro.img
https://neurozan.github.io/PicoAdBlocker/pro.man
```

Antes da primeira vez: *Settings > Pages > Build and deployment > Source:
GitHub Actions*.

As listas da HaGeZi são GPL-3.0; o workflow publica ao lado um
`NOTICE.txt` com a origem e o endereço deste repositório.

Nada é publicado se a lista tiver uma linha que não seja um domínio, se o
número de entradas não bater com o cabeçalho, se um setor encher ou se a
pesquisa em C discordar da referência em Python.

## No PC

```
make test                                   # testes (Python + C)
python3 tools/build_list.py --list pro --input pro-onlydomains.txt --out site/pro
build/list_check verify site/pro.img site/pro.man
echo ads.example.com | build/list_check query site/pro.img
make build/fuzz_list && build/fuzz_list -max_total_time=60   # precisa de clang
# também: fuzz_http, fuzz_dns_protocol, fuzz_cname_chain
```

## Estrutura

```
common/      código C partilhado pelo firmware e pelas ferramentas
tools/       gerador (Python), list_check (C) e autoteste
tests/       testes e fuzzers
firmware/    projeto Pico SDK para o Pico 2 W
```

## Licença

GPL-3.0 (ver [`LICENSE`](LICENSE)), a mesma das listas
[HaGeZi](https://github.com/hagezi/dns-blocklists) de que as imagens
publicadas derivam.
