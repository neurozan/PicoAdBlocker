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
| 2 | Esqueleto no Pico 2 W: Wi-Fi, DHCP, página de estado | a seguir |
| 3 | DNS a partir da flash | |
| 4 | Atualização automática | |
| 5 | Acabamento | |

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
```

## Estrutura

```
common/      código C partilhado pelo firmware e pelas ferramentas
tools/       gerador (Python), list_check (C) e autoteste
tests/       testes e fuzzer
firmware/    projeto Pico SDK (fase 2)
```
