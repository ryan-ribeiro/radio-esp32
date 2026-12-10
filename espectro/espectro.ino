/*
  espectro.ino — Analisador de espectro grosseiro para 2,4 GHz (canais Wi-Fi 1–13)

  O ESP32 percorre os canais 1–13 continuamente em modo promíscuo e, para cada
  canal, mede durante DWELL_MS:
    - quadros e bytes recebidos (ocupação)
    - RSSI máximo e médio dos quadros
    - ruído de fundo (noise_floor) informado pelo rádio
    - redes (BSSIDs) que estão transmitindo beacons

  Saída: uma linha JSON por medição na serial USB (921600 baud).
  Para ver graficamente, abra o arquivo visualizador.html (nesta pasta) no
  Chrome ou Edge e clique em "Conectar". Feche o Monitor Serial da IDE antes.

  Limitações: resolução de um canal (20 MHz) e só enxerga sinais que o rádio
  Wi-Fi consegue decodificar. Micro-ondas, Bluetooth e transmissores não-Wi-Fi
  aparecem no máximo como aumento do noise_floor.
*/

#include <WiFi.h>
#include "esp_wifi.h"

// ===================== Configuração =====================
static const uint32_t BAUD        = 921600;
static const uint16_t DWELL_MS    = 150;  // tempo em cada canal (13 canais ≈ 2 s por varredura)
static const uint8_t  MAX_CHANNEL = 13;

#define CAPTURE_BYTES 128
#define QUEUE_LEN     64
#define MAX_APS       64

// ===================== Estruturas =====================
struct RawFrame {
  uint16_t len;
  uint16_t capLen;
  int8_t   rssi;
  int8_t   noise;
  uint8_t  channel;
  uint8_t  data[CAPTURE_BYTES];
};

struct ChanStats {
  uint32_t frames, bytes;
  int32_t  rssiSum;
  int8_t   rssiMax;
  int32_t  noiseSum;
  uint32_t noiseN;
  uint8_t  aps;
};

struct ApInfo {
  bool     used;
  uint8_t  bssid[6];
  char     ssid[33];
  uint8_t  channel;
  int8_t   rssi;
  bool     seenThisSweep;
  uint32_t lastSeen;
};

static QueueHandle_t frameQueue;
static volatile uint32_t droppedFrames = 0;
static ChanStats stats;
static ApInfo    aps[MAX_APS];
static uint8_t   curChannel = 1;
static uint32_t  dwellStart = 0;
static uint32_t  sweepCount = 0;

// BSSIDs que já deram beacon no canal atual (para contar redes por canal)
static uint8_t seenBssid[MAX_APS][6];
static uint8_t seenCount = 0;

// ===================== Rádio =====================
static void snifferCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA && type != WIFI_PKT_CTRL) return;
  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
  RawFrame f;
  f.len     = pkt->rx_ctrl.sig_len;
  f.rssi    = pkt->rx_ctrl.rssi;
  f.noise   = pkt->rx_ctrl.noise_floor;
  f.channel = pkt->rx_ctrl.channel;
  uint16_t n = f.len > CAPTURE_BYTES ? CAPTURE_BYTES : f.len;
  // Quadros de controle só interessam pela contagem/RSSI; não copiamos o conteúdo.
  if (type == WIFI_PKT_CTRL) n = 0;
  f.capLen = n;
  if (n) memcpy(f.data, pkt->payload, n);
  if (xQueueSend(frameQueue, &f, 0) != pdTRUE) droppedFrames++;
}

static void setCountryBR() {
  wifi_country_t c = {};
  strcpy(c.cc, "BR");
  c.schan  = 1;
  c.nchan  = MAX_CHANNEL;
  c.policy = WIFI_COUNTRY_POLICY_MANUAL;
  esp_wifi_set_country(&c);
}

// ===================== Parsing de beacons =====================
static inline bool macEq(const uint8_t* a, const uint8_t* b) { return memcmp(a, b, 6) == 0; }

static void parseBeacon(const RawFrame& f) {
  size_t frameEnd = f.len >= 4 ? f.len - 4 : 0;  // sig_len inclui FCS
  size_t end      = frameEnd < f.capLen ? frameEnd : f.capLen;
  if (end < 36) return;

  const uint8_t* bssid = f.data + 16;
  char    ssid[33] = {0};
  uint8_t apCh = f.channel;

  const uint8_t* p = f.data + 36;
  const uint8_t* e = f.data + end;
  while (p + 2 <= e) {
    uint8_t id = p[0], l = p[1];
    const uint8_t* v = p + 2;
    if (v + l > e) break;
    if (id == 0 && l <= 32) {
      bool allZero = true;
      for (uint8_t i = 0; i < l; i++) if (v[i]) { allZero = false; break; }
      if (!allZero) { memcpy(ssid, v, l); ssid[l] = 0; }
    } else if (id == 3 && l >= 1) {
      apCh = v[0];
    }
    p = v + l;
  }

  // conta redes distintas neste canal
  bool known = false;
  for (uint8_t i = 0; i < seenCount; i++) if (macEq(seenBssid[i], bssid)) { known = true; break; }
  if (!known && seenCount < MAX_APS) { memcpy(seenBssid[seenCount++], bssid, 6); stats.aps++; }

  // tabela de redes
  ApInfo* slot = nullptr;
  for (auto& a : aps) if (a.used && macEq(a.bssid, bssid)) { slot = &a; break; }
  if (!slot) for (auto& a : aps) if (!a.used) { slot = &a; break; }
  if (!slot) {
    slot = &aps[0];
    for (auto& a : aps) if (a.lastSeen < slot->lastSeen) slot = &a;
  }
  if (!slot->used || !macEq(slot->bssid, bssid)) {
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    memcpy(slot->bssid, bssid, 6);
  }
  if (ssid[0]) strncpy(slot->ssid, ssid, 32);
  slot->channel       = apCh;
  slot->rssi          = f.rssi;
  slot->seenThisSweep = true;
  slot->lastSeen      = millis();
}

static void processFrame(const RawFrame& f) {
  stats.frames++;
  stats.bytes   += f.len;
  stats.rssiSum += f.rssi;
  if (f.rssi > stats.rssiMax) stats.rssiMax = f.rssi;
  stats.noiseSum += f.noise;
  stats.noiseN++;

  if (f.capLen >= 24) {
    uint8_t ftype = (f.data[0] >> 2) & 0x3;
    uint8_t sub   = (f.data[0] >> 4) & 0xF;
    if (ftype == 0 && (sub == 8 || sub == 5)) parseBeacon(f);  // beacon / probe response
  }
}

static void drainQueue() {
  static RawFrame f;
  while (xQueueReceive(frameQueue, &f, 0) == pdTRUE) processFrame(f);
}

// ===================== Saída JSON =====================
static void printJsonString(const char* s) {
  Serial.write('"');
  for (const char* p = s; *p; p++) {
    uint8_t c = (uint8_t)*p;
    if (c == '"' || c == '\\') { Serial.write('\\'); Serial.write(c); }
    else if (c < 0x20) Serial.printf("\\u%04x", c);
    else Serial.write(c);
  }
  Serial.write('"');
}

static void printChannel(uint32_t ms) {
  int ravg = stats.frames ? (int)(stats.rssiSum / (int32_t)stats.frames) : 0;
  int nf   = stats.noiseN ? (int)(stats.noiseSum / (int32_t)stats.noiseN) : 0;
  Serial.printf("{\"t\":\"ch\",\"ch\":%u,\"ms\":%lu,\"n\":%lu,\"b\":%lu,\"rmax\":%d,\"ravg\":%d,\"nf\":%d,\"ap\":%u,\"drop\":%lu}\n",
                curChannel, (unsigned long)ms, (unsigned long)stats.frames, (unsigned long)stats.bytes,
                stats.frames ? stats.rssiMax : 0, ravg, nf, stats.aps, (unsigned long)droppedFrames);
}

static void printSweepEnd() {
  for (auto& a : aps) {
    if (!a.used || !a.seenThisSweep) continue;
    Serial.printf("{\"t\":\"ap\",\"bssid\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ssid\":",
                  a.bssid[0], a.bssid[1], a.bssid[2], a.bssid[3], a.bssid[4], a.bssid[5]);
    printJsonString(a.ssid);
    Serial.printf(",\"ch\":%u,\"rssi\":%d}\n", a.channel, a.rssi);
    a.seenThisSweep = false;
  }
  Serial.printf("{\"t\":\"sweep\",\"i\":%lu,\"dwell\":%u}\n", (unsigned long)sweepCount, DWELL_MS);
}

static void beginDwell(uint8_t ch) {
  curChannel = ch;
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  xQueueReset(frameQueue);  // descarta quadros do canal anterior ainda na fila
  memset(&stats, 0, sizeof(stats));
  stats.rssiMax = -128;
  seenCount     = 0;
  droppedFrames = 0;
  dwellStart    = millis();
}

// ===================== Setup / loop =====================
void setup() {
  Serial.setTxBufferSize(4096);
  Serial.begin(BAUD);
  delay(300);

  frameQueue = xQueueCreate(QUEUE_LEN, sizeof(RawFrame));

  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  setCountryBR();

  wifi_promiscuous_filter_t flt = {};
  flt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL;
  esp_wifi_set_promiscuous_filter(&flt);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);
  esp_wifi_set_promiscuous(true);

  Serial.printf("{\"t\":\"hello\",\"fw\":\"espectro\",\"dwell\":%u,\"maxch\":%u}\n", DWELL_MS, MAX_CHANNEL);
  beginDwell(1);
}

void loop() {
  drainQueue();

  uint32_t elapsed = millis() - dwellStart;
  if (elapsed >= DWELL_MS) {
    drainQueue();
    printChannel(elapsed);
    if (curChannel >= MAX_CHANNEL) {
      sweepCount++;
      printSweepEnd();
      beginDwell(1);
    } else {
      beginDwell(curChannel + 1);
    }
  }
  delay(1);
}
