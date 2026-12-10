# radio_esp32

Dois projetos para estudar o Wi-Fi de 2,4 GHz com um ESP32:

| Pasta | O que faz | Como ver os dados |
|---|---|---|
| [`sniffer_ap/`](sniffer_ap/) | Captura quadros Wi-Fi (modo promíscuo) e mostra redes, aparelhos e tráfego | Página web servida pelo próprio ESP32 (access point) |
| [`espectro/`](espectro/) | Analisador de espectro grosseiro: varre os canais 1–13 e mede ocupação, sinal e ruído | `visualizador.html` no Chrome/Edge, via USB serial |

> Use apenas em redes suas ou com autorização. O conteúdo dos quadros de dados vai criptografado (WPA2/WPA3) e não é exibido; ainda assim, capturar metadados de terceiros pode ter implicações legais (Lei 9.296/96, LGPD).

---

## Conceitos básicos

Leia esta seção primeiro: os dois painéis usam estes termos.

**Canal**: uma faixa de frequência do Wi-Fi. No Brasil vão do canal 1 (2.412 MHz) ao 13 (2.472 MHz), de 5 em 5 MHz. Um sinal Wi-Fi ocupa ~20–22 MHz, então canais vizinhos **se sobrepõem**. Só 1, 6 e 11 não se sobrepõem entre si.

**Quadro** (*frame*): a unidade de transmissão do Wi-Fi. Cabeçalho sempre legível (tipo e endereços MAC) e corpo às vezes criptografado. Há três tipos:
- **Gerenciamento**: beacons (o roteador se anuncia), probe requests/responses (procura de redes), associação.
- **Controle**: ACK, RTS/CTS. São pequenos e coordenam quem fala quando.
- **Dados**: o conteúdo de fato (criptografado).

**RSSI** (dBm): potência com que um quadro chegou ao ESP32. Quanto mais perto de zero, mais forte.

| RSSI | Interpretação |
|---|---|
| −30 a −50 dBm | Muito forte (bem perto) |
| −50 a −65 dBm | Bom |
| −65 a −75 dBm | Razoável |
| −75 a −90 dBm | Fraco, perto do limite |

**Ruído** (dBm): estimativa do chip para o "chão" de ruído **dentro do canal (~20 MHz)**, referido à antena. O mínimo físico fica em ~−95 dBm (ruído térmico + ruído do receptor). Se subir, há interferência não-Wi-Fi no canal (micro-ondas, USB 3.0 perto da antena, transmissores analógicos). É uma estimativa grosseira e sem calibração: compare canais e momentos **na mesma placa**, não valores absolutos.

**SNR** = RSSI − ruído. Mais útil que o RSSI sozinho:

| SNR | Na prática |
|---|---|
| > 25 dB | Ótimo |
| 15–25 dB | Bom |
| 10–15 dB | Fraco, lento |
| < 10 dB | Mal conecta |

**MAC aleatório**: celulares modernos usam um endereço MAC falso, que muda de tempos em tempos, para não serem rastreados. Ele é reconhecido pelo 2º caractere do MAC ser `2`, `6`, `A` ou `E`. Um mesmo aparelho pode aparecer como **várias linhas**.

---

## 1. Sniffer com painel web (`sniffer_ap/`)

### Como usar

1. Grave `sniffer_ap/sniffer_ap.ino` (placa ESP32, core Arduino 3.x).
2. Conecte o PC à rede **`ESP32-Sniffer`** (senha **`sniffer123`**).
3. Abra **http://192.168.4.1**. A página se atualiza sozinha a cada 2 s.

Configurações no topo do `.ino`: `AP_SSID`, `AP_PASS`, `AP_CHANNEL` (padrão 6), `SCAN_DWELL_MS` (tempo por canal na varredura).

### Limitação principal: um rádio só

Enquanto o AP está no ar, o ESP32 **escuta apenas o canal do AP** (canal 6) e, com sinal mais fraco, um pouco dos canais vizinhos. Para ver os outros canais, use **Varrer canais 1–13**:

- o AP **sai do ar** pela duração escolhida (10 a 90 s);
- o rádio percorre os canais 1 a 13 (250 ms em cada) capturando tudo;
- o AP volta e o PC **reconecta sozinho**. A página mostra uma faixa amarela enquanto isso acontece.

### Cabeçalho

| Campo | Significado |
|---|---|
| **Modo** | `AP no canal 6 (escutando só ele)` no normal, ou `varredura` |
| **Mgmt** | Total de quadros de gerenciamento capturados desde o início/limpeza |
| **Dados** | Total de quadros de dados capturados |
| **Descartados** | Quadros perdidos porque chegaram mais rápido do que o ESP32 conseguia processar. Alguns são normais; muitos significam que as tabelas estão subestimando o tráfego |
| **Uptime** | Tempo desde que o ESP32 ligou |
| **Duração / Varrer canais 1–13** | Inicia a varredura (ver acima) |
| **Limpar** | Zera tabelas e contadores |

Os contadores **Mgmt** e **Dados** incluem o tráfego entre o seu PC e o próprio ESP32. As tabelas, não: esse tráfego é filtrado.

### Tabela "Redes (beacons)"

Montada a partir dos **beacons** e **probe responses** dos roteadores. Ordenada pelo sinal mais forte.

| Coluna | Significado |
|---|---|
| **SSID** | Nome da rede. `<oculta>` = a rede não divulga o nome. Se algum aparelho pedir por ela e ela responder, o nome real aparece |
| **BSSID** | MAC do ponto de acesso. Um mesmo roteador pode ter vários (um por banda ou por rede de convidados) |
| **Canal** | Canal anunciado pela rede (lido do próprio beacon, não do canal onde o ESP32 estava) |
| **Segurança** | `Aberta`, `WEP`, `WPA`, `WPA/WPA2`, `WPA2`, `WPA2/WPA3` (modo de transição), `WPA3`, `Enterprise` (login individual, 802.1X), `OWE` (aberta, mas criptografada). `Aberta` e `WEP` ficam em vermelho: são inseguras |
| **RSSI** | Sinal do último beacon. Barra verde > −60, amarela > −75, vermelha abaixo disso |
| **Quadros** | Quantos beacons/probe responses dessa rede foram capturados. Um roteador emite ~10 beacons/s; com o ESP32 no mesmo canal, a contagem sobe rápido |
| **Visto há** | Tempo desde o último quadro dessa rede |

### Tabela "Probe requests"

Aparelhos (celulares, notebooks, IoT) **procurando redes**. Ordenada pelo mais recente.

| Coluna | Significado |
|---|---|
| **MAC** | Endereço de quem enviou |
| **Tipo** | `aleatório` (MAC falso, típico de celular moderno) ou `fabricante` (MAC real, comum em notebooks antigos e IoT) |
| **Redes procuradas** | `qualquer rede` = probe genérico ("quem está aí?"). Um nome = probe direcionado ("a rede X está aí?"), que revela uma rede salva no aparelho, frequentemente uma rede oculta. Guarda até 4 nomes por aparelho |
| **RSSI / Canal** | Sinal e canal do último probe |
| **Qtde** | Quantos probes desse MAC foram vistos |
| **Visto há** | Tempo desde o último probe |

**Como interpretar:**
- Celulares procuram redes mesmo conectados, mas muito menos. A frequência aumenta com a tela ligada, sem Wi-Fi ou ao abrir as configurações de Wi-Fi.
- O celular varre canal por canal; com o AP no ar, o ESP32 só pega os probes enviados no canal 6 e vizinhos.
- **Não use o número de linhas para contar pessoas**: um celular com MAC aleatório vira várias linhas.

### Tabela "Tráfego de dados"

Quadros de **dados** agrupados por par **transmissor → receptor**. Ordenada por bytes.

| Coluna | Significado |
|---|---|
| **Transmissor → Receptor** | MACs de quem enviou e de quem recebeu. O sentido inverso aparece em outra linha |
| **Rede (BSSID)** | A qual rede o quadro pertence, com o nome quando o beacon dessa rede já foi visto. `WDS` = quadro entre dois pontos de acesso (repetidor/mesh) |
| **Quadros / Bytes** | Quantidade e volume acumulados nesse sentido |
| **RSSI** | Sinal do transmissor no último quadro: indica proximidade **de quem transmite**, não do receptor |
| **Canal / Visto há** | Canal e tempo desde o último quadro |

**Como interpretar:**
- Muitos bytes **roteador → aparelho** costuma ser download/streaming; **aparelho → roteador**, upload.
- **ocultar broadcast/multicast** (ligado por padrão) esconde quadros "para todos" (`FF:FF:FF:FF:FF:FF` e MACs de grupo), como anúncios de impressoras e Chromecast.
- O **conteúdo** (sites, mensagens, senhas) não aparece: está criptografado.

### Limites de memória

Cada tabela guarda até **48 entradas**. Quando enche, a entrada vista há mais tempo é substituída.

---

## 2. Analisador de espectro (`espectro/`)

### Como usar

1. Grave `espectro/espectro.ino`.
2. **Feche o Monitor Serial da IDE** e qualquer programa que use a porta COM.
3. Abra `espectro/visualizador.html` no **Chrome ou Edge** (Firefox não tem Web Serial).
4. Clique em **Conectar ao ESP32** e escolha a porta.

O ESP32 reinicia ao conectar; as medições começam em 1–2 s. O botão **Demonstração** (ou abrir `visualizador.html#demo`) mostra a interface com **dados simulados**, sinalizados por uma faixa amarela.

### Como a medição funciona

O ESP32 fica **150 ms em cada canal** (`DWELL_MS`), do 1 ao 13, e repete. Uma varredura completa leva ~2 s. Em cada canal ele conta todos os quadros que consegue decodificar (gerenciamento, controle e dados) e registra RSSI e ruído.

**O que o analisador não vê:** sinais que o rádio Wi-Fi não decodifica. Micro-ondas, Bluetooth e transmissores proprietários não aparecem como quadros; no máximo, aumentam o **ruído** ou reduzem os **quadros/s** das redes afetadas. A resolução é de **um canal (20 MHz)**, não um espectro contínuo.

### Cabeçalho

| Campo | Significado |
|---|---|
| **Status** | `conectado`, `desconectado` ou `demonstração` |
| **Varreduras** | Varreduras completas (1→13) recebidas |
| **Tempo por canal** | `DWELL_MS` configurado no firmware |
| **Quadros descartados** | Perdidos no último canal medido por excesso de tráfego. Se for alto com frequência, os quadros/s daquele canal estão subestimados |

### Gráfico "Quadros por segundo em cada canal"

Uma barra por canal, com a **última medição** de cada um. É a medida principal de **ocupação**: mais quadros/s, mais disputa pelo ar. Passe o mouse para ver todos os números do canal.

- Um canal costuma "vazar" para os vizinhos: uma rede movimentada no canal 6 também gera barras nos canais 4–8 (mais baixas).
- Os quadros de controle (ACKs) entram na conta, então tráfego intenso de dados gera ~2× quadros.
- Valores variam bastante de uma varredura para outra: 150 ms é uma amostra curta.

### Gráfico "Redes detectadas por frequência"

Cada **trapézio** é uma rede, desenhada nos ~22 MHz que ocupa em torno do canal que ela anuncia. A **altura** é o RSSI do último beacon (eixo em dBm). Mostra **sobreposição**: trapézios que se cruzam disputam o mesmo ar.

- Só a rede mais forte de cada canal recebe rótulo (até 6, nome cortado em 16 caracteres). Passe o mouse em qualquer trapézio para ver SSID, BSSID, canal e RSSI.
- Uma rede some do gráfico após **30 s** sem beacons.
- Redes de 40 MHz aparecem com a largura de 20 MHz (o firmware não lê a largura de canal).

### Gráfico "Histórico: RSSI máximo por canal (cascata)"

Uma **coluna por canal** e uma **linha por varredura**, com a mais recente no topo. Guarda as últimas 90 varreduras (~3 min). A cor é o RSSI máximo daquele canal naquela varredura:

- cinza escuro (cor do fundo) = nenhum quadro;
- azul escuro → azul claro = de −95 dBm (fraco) a −30 dBm (forte).

Serve para ver o que é **intermitente**: um canal que acende e apaga indica uso esporádico (por exemplo, um aparelho que transmite de tempos em tempos). Passe o mouse para ver o valor de cada célula.

### Tabela por canal

Os mesmos dados dos gráficos, em números:

| Coluna | Significado |
|---|---|
| **Quadros/s** | Quadros recebidos ÷ tempo no canal |
| **KB/s** | Volume recebido ÷ tempo no canal |
| **RSSI máx** | Quadro mais forte recebido no canal (pode ser de uma rede vizinha que vazou) |
| **RSSI médio** | Média de todos os quadros, incluindo ACKs e redes fracas |
| **Ruído** | Média do ruído estimado pelo chip (ver *Conceitos básicos*). Aparece `—` se nenhum quadro chegou, pois o valor vem anexado aos quadros |
| **Redes** | BSSIDs distintos cujos beacons foram ouvidos **enquanto sintonizado nesse canal**. Inclui redes de canais vizinhos que vazaram, então a soma da coluna é maior que o número real de redes |

### Log da serial

Painel recolhível no fim da página, para diagnóstico.

| Item | Significado |
|---|---|
| **Erros de linha** | Falhas momentâneas na serial (Break, Framing...). 1–2 logo ao conectar é normal: é o ESP32 reiniciando |
| **Reinícios do ESP32** | Quantas vezes o firmware reiniciou depois da conexão. Se fica subindo, a placa está em loop de reset (alimentação fraca, cabo ruim, hub USB) |
| **Mensagens** | Tudo que não é medição: abertura e fechamento da porta, erros e textos impressos pelo ESP32 ao travar |

### Interpretando na prática

- **Escolher canal para o seu roteador:** prefira 1, 6 ou 11, o que tiver menos **quadros/s** e menos redes fortes sobrepostas.
- **Investigar interferência:** compare o **Ruído** entre canais e entre momentos (por exemplo, com o micro-ondas ligado e desligado). Se o ruído não mudar, uma pista indireta é a queda de quadros/s nos canais afetados.
- **Qualidade do enlace:** calcule o SNR (RSSI da rede − ruído do canal) e use a tabela de *Conceitos básicos*.

---

## Problemas comuns

| Sintoma | Causa provável / solução |
|---|---|
| Página do sniffer não abre | O PC precisa estar na rede `ESP32-Sniffer`; o Windows pode trocar de rede sozinho por falta de internet. Use `http://`, não `https://` |
| Faixa amarela "sem conexão" após varrer | Normal durante a varredura; espere o PC reconectar ao `ESP32-Sniffer` |
| Visualizador não abre a porta | Outro programa (Monitor Serial, PuTTY) está usando a COM |
| "Nenhuma medição recebida" | O `espectro.ino` não está gravado nesta placa, ou a porta escolhida é outra |
| Reinícios do ESP32 subindo | Alimentação insuficiente: troque o cabo USB, ligue direto no PC sem hub |
| Muitos "Descartados" | Ambiente com muito tráfego; os números ficam subestimados, mas as proporções entre canais continuam úteis |
