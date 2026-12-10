/*
  sniffer_ap.ino — Sniffer Wi-Fi (modo promíscuo) com painel web via Access Point

  O ESP32 cria a rede "ESP32-Sniffer" (senha "sniffer123"). Conecte o PC nela e
  abra http://192.168.4.1 no navegador.

  O painel mostra:
    - Redes (beacons / probe responses): SSID, BSSID, canal, segurança, RSSI
    - Probe requests: dispositivos procurando redes, MAC aleatório ou não
    - Tráfego de dados: quem transmite para quem, quadros, bytes e RSSI

  Limitação física: o ESP32 tem um rádio só. Com o AP no ar, ele escuta apenas o
  canal do AP (AP_CHANNEL). O botão "Varrer canais" derruba o AP por N segundos,
  percorre os canais 1–13 e depois religa o AP (o PC reconecta sozinho).

  Placa: qualquer ESP32 com Wi-Fi 2,4 GHz (testado na compilação com o core 3.x).
  Use apenas em redes suas ou com autorização.
*/

#include <WiFi.h>
#include <WebServer.h>
#include "esp_wifi.h"

// ===================== Configuração =====================
static const char*    AP_SSID       = "ESP32-Sniffer";
static const char*    AP_PASS       = "sniffer123";  // mínimo de 8 caracteres
static const uint8_t  AP_CHANNEL    = 6;
static const uint16_t SCAN_DWELL_MS = 250;           // tempo em cada canal na varredura
static const uint8_t  MAX_CHANNEL   = 13;            // Brasil: canais 1–13

#define MAX_APS        48
#define MAX_PROBES     48
#define MAX_LINKS      48
#define MAX_PROBE_SSID 4
#define CAPTURE_BYTES  320   // bytes copiados de cada quadro (cabeçalho + IEs)
#define QUEUE_LEN      24

// ===================== Estruturas =====================
struct RawFrame {
  uint16_t len;     // sig_len informado pelo rádio (inclui FCS de 4 bytes)
  uint16_t capLen;  // bytes efetivamente copiados
  int8_t   rssi;
  uint8_t  channel;
  uint8_t  data[CAPTURE_BYTES];
};

struct ApInfo {
  bool        used;
  uint8_t     bssid[6];
  char        ssid[33];
  bool        hidden;
  uint8_t     channel;
  int8_t      rssi;
  const char* sec;
  uint32_t    frames;
  uint32_t    lastSeen;
};

struct ProbeInfo {
  bool     used;
  uint8_t  mac[6];
  char     ssids[MAX_PROBE_SSID][33];
  uint8_t  nSsids;
  bool     wildcard;
  int8_t   rssi;
  uint8_t  channel;
  uint32_t count;
  uint32_t lastSeen;
};

struct LinkInfo {
  bool     used;
  uint8_t  ta[6];     // transmissor
  uint8_t  ra[6];     // receptor
  uint8_t  bssid[6];
  bool     hasBssid;
  int8_t   rssi;
  uint8_t  channel;
  uint32_t frames;
  uint32_t bytes;
  uint32_t lastSeen;
};

struct IeSummary {
  char    ssid[33];
  bool    ssidPresent;
  bool    hidden;
  uint8_t channel;
  bool    rsn, wpa;
  bool    akmPsk, akmSae, akmEnt, akmOwe;
};

// ===================== Estado global =====================
static WebServer     server(80);
static QueueHandle_t frameQueue;
static volatile uint32_t droppedFrames = 0;

static ApInfo    aps[MAX_APS];
static ProbeInfo probes[MAX_PROBES];
static LinkInfo  links[MAX_LINKS];
static uint8_t   apMac[6];

static uint32_t cntMgmt = 0, cntData = 0;

enum RunMode { MODE_AP, MODE_SCAN };
static RunMode  runMode = MODE_AP;
static uint32_t scanEndAt = 0, nextHopAt = 0, scanStartAt = 0;
static uint8_t  scanChannel = 1;
static uint32_t pendingScanSecs = 0;

// ===================== Callback do rádio =====================
// Roda na task do Wi-Fi: só copia o quadro para a fila, sem processar.
static void snifferCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA) return;
  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;

  RawFrame f;
  f.len     = pkt->rx_ctrl.sig_len;
  f.rssi    = pkt->rx_ctrl.rssi;
  f.channel = pkt->rx_ctrl.channel;
  uint16_t n = f.len > CAPTURE_BYTES ? CAPTURE_BYTES : f.len;
  f.capLen = n;
  memcpy(f.data, pkt->payload, n);

  if (xQueueSend(frameQueue, &f, 0) != pdTRUE) droppedFrames++;
}

static void startPromiscuous() {
  wifi_promiscuous_filter_t flt = {};
  flt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
  esp_wifi_set_promiscuous_filter(&flt);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);
  esp_wifi_set_promiscuous(true);
}

static void setCountryBR() {
  wifi_country_t c = {};
  strcpy(c.cc, "BR");
  c.schan  = 1;
  c.nchan  = MAX_CHANNEL;
  c.policy = WIFI_COUNTRY_POLICY_MANUAL;
  esp_wifi_set_country(&c);
}

// ===================== Utilitários =====================
static inline bool macEq(const uint8_t* a, const uint8_t* b) { return memcmp(a, b, 6) == 0; }

static void macToStr(const uint8_t* m, char* out) {
  sprintf(out, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

// Procura uma entrada; se não existir, usa uma livre ou substitui a mais antiga.
template <typename T, size_t N, typename Match>
static T* findOrAlloc(T (&arr)[N], Match match) {
  for (auto& e : arr) if (e.used && match(e)) return &e;
  for (auto& e : arr) if (!e.used) { memset(&e, 0, sizeof(T)); e.used = true; return &e; }
  T* oldest = &arr[0];
  for (auto& e : arr) if (e.lastSeen < oldest->lastSeen) oldest = &e;
  memset(oldest, 0, sizeof(T));
  oldest->used = true;
  return oldest;
}

// ===================== Parsing 802.11 =====================
static void parseRsn(const uint8_t* v, uint8_t l, IeSummary& s) {
  // versão(2) + cifra de grupo(4) = 6, depois a lista de cifras par a par
  size_t o = 6;
  if (l < o + 2) return;
  uint16_t pc = v[o] | (v[o + 1] << 8);
  o += 2 + 4 * (size_t)pc;
  if (l < o + 2) return;
  uint16_t ac = v[o] | (v[o + 1] << 8);
  o += 2;
  for (uint16_t i = 0; i < ac && o + 4 <= l; i++, o += 4) {
    if (v[o] != 0x00 || v[o + 1] != 0x0F || v[o + 2] != 0xAC) continue;
    switch (v[o + 3]) {
      case 1: case 3: case 5: case 11: case 12: case 13: s.akmEnt = true; break;
      case 2: case 4: case 6:                          s.akmPsk = true; break;
      case 8: case 9: case 24: case 25:                s.akmSae = true; break;
      case 18:                                         s.akmOwe = true; break;
    }
  }
}

static void parseIEs(const uint8_t* p, const uint8_t* end, IeSummary& s) {
  memset(&s, 0, sizeof(s));
  while (p + 2 <= end) {
    uint8_t id = p[0], l = p[1];
    const uint8_t* v = p + 2;
    if (v + l > end) break;
    switch (id) {
      case 0: {  // SSID
        s.ssidPresent = true;
        bool allZero = true;
        for (uint8_t i = 0; i < l; i++) if (v[i]) { allZero = false; break; }
        s.hidden = (l == 0 || allZero);
        if (!s.hidden && l <= 32) { memcpy(s.ssid, v, l); s.ssid[l] = 0; }
        break;
      }
      case 3:  // DS Parameter Set = canal
        if (l >= 1) s.channel = v[0];
        break;
      case 48:  // RSN (WPA2/WPA3)
        s.rsn = true;
        parseRsn(v, l, s);
        break;
      case 221:  // Vendor: WPA1 = 00:50:F2 tipo 1
        if (l >= 4 && v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xF2 && v[3] == 0x01) s.wpa = true;
        break;
    }
    p = v + l;
  }
}

static const char* securityLabel(bool privacy, const IeSummary& s) {
  if (s.rsn) {
    if (s.akmEnt)               return "Enterprise";
    if (s.akmSae && s.akmPsk)   return "WPA2/WPA3";
    if (s.akmSae)               return "WPA3";
    if (s.akmOwe)               return "OWE";
    if (s.akmPsk)               return s.wpa ? "WPA/WPA2" : "WPA2";
    return "RSN";
  }
  if (s.wpa)   return "WPA";
  if (privacy) return "WEP";
  return "Aberta";
}

static void handleBeacon(const RawFrame& f, size_t end, bool isBeacon) {
  const uint8_t* d     = f.data;
  const uint8_t* bssid = d + 16;
  if (macEq(d + 10, apMac)) return;  // ignora o próprio AP

  uint16_t cap = d[34] | (d[35] << 8);
  IeSummary s;
  parseIEs(d + 36, d + end, s);

  ApInfo* ap = findOrAlloc(aps, [&](const ApInfo& e) { return macEq(e.bssid, bssid); });
  memcpy(ap->bssid, bssid, 6);
  // Probe responses de redes ocultas costumam revelar o SSID: guardamos o nome se aparecer.
  if (!s.hidden && s.ssid[0]) strncpy(ap->ssid, s.ssid, 32);
  ap->hidden   = ap->ssid[0] == 0;
  ap->channel  = s.channel ? s.channel : f.channel;
  ap->rssi     = f.rssi;
  ap->sec      = securityLabel(cap & 0x0010, s);
  ap->frames++;
  ap->lastSeen = millis();
  (void)isBeacon;
}

static void handleProbeRequest(const RawFrame& f, size_t end) {
  const uint8_t* d   = f.data;
  const uint8_t* src = d + 10;
  if (macEq(src, apMac)) return;

  IeSummary s;
  parseIEs(d + 24, d + end, s);

  ProbeInfo* p = findOrAlloc(probes, [&](const ProbeInfo& e) { return macEq(e.mac, src); });
  memcpy(p->mac, src, 6);
  if (!s.ssid[0]) {
    p->wildcard = true;  // "qualquer rede"
  } else {
    bool known = false;
    for (uint8_t i = 0; i < p->nSsids; i++) if (!strcmp(p->ssids[i], s.ssid)) { known = true; break; }
    if (!known && p->nSsids < MAX_PROBE_SSID) strncpy(p->ssids[p->nSsids++], s.ssid, 32);
  }
  p->rssi     = f.rssi;
  p->channel  = f.channel;
  p->count++;
  p->lastSeen = millis();
}

static void handleData(const RawFrame& f) {
  const uint8_t* d  = f.data;
  const uint8_t* a1 = d + 4;   // receptor
  const uint8_t* a2 = d + 10;  // transmissor
  const uint8_t* a3 = d + 16;
  if (macEq(a1, apMac) || macEq(a2, apMac)) return;  // ignora o tráfego do PC com o painel

  bool toDS = d[1] & 0x01, fromDS = d[1] & 0x02;
  const uint8_t* bssid = nullptr;
  if (!toDS && !fromDS) bssid = a3;
  else if (toDS && !fromDS) bssid = a1;
  else if (!toDS && fromDS) bssid = a2;

  LinkInfo* l = findOrAlloc(links, [&](const LinkInfo& e) { return macEq(e.ta, a2) && macEq(e.ra, a1); });
  memcpy(l->ta, a2, 6);
  memcpy(l->ra, a1, 6);
  l->hasBssid = bssid != nullptr;
  if (bssid) memcpy(l->bssid, bssid, 6);
  l->rssi    = f.rssi;
  l->channel = f.channel;
  l->frames++;
  l->bytes   += f.len;
  l->lastSeen = millis();
}

static void processFrame(const RawFrame& f) {
  if (f.capLen < 24) return;
  uint8_t ftype = (f.data[0] >> 2) & 0x3;
  uint8_t sub   = (f.data[0] >> 4) & 0xF;

  // Limite útil: o menor entre o que foi copiado e o quadro sem o FCS.
  size_t frameEnd = f.len >= 4 ? f.len - 4 : 0;
  size_t end      = frameEnd < f.capLen ? frameEnd : f.capLen;

  if (ftype == 0) {
    cntMgmt++;
    if ((sub == 8 || sub == 5) && end >= 36) handleBeacon(f, end, sub == 8);
    else if (sub == 4)                       handleProbeRequest(f, end);
  } else if (ftype == 2) {
    cntData++;
    handleData(f);
  }
}

// ===================== AP / varredura =====================
static void startAccessPoint() {
  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, AP_PASS, AP_CHANNEL);
  setCountryBR();
  esp_wifi_get_mac(WIFI_IF_AP, apMac);
  startPromiscuous();
  runMode = MODE_AP;
}

static void startScan(uint32_t secs) {
  esp_wifi_set_promiscuous(false);
  WiFi.mode(WIFI_STA);  // derruba o AP; em STA ocioso podemos trocar de canal livremente
  WiFi.disconnect();
  setCountryBR();
  startPromiscuous();
  scanChannel = 1;
  esp_wifi_set_channel(scanChannel, WIFI_SECOND_CHAN_NONE);
  scanStartAt = millis();
  scanEndAt   = scanStartAt + secs * 1000UL;
  nextHopAt   = scanStartAt + SCAN_DWELL_MS;
  runMode     = MODE_SCAN;
  Serial.printf("Varredura iniciada (%lu s)\n", (unsigned long)secs);
}

static void updateScan() {
  uint32_t now = millis();
  if ((int32_t)(now - scanEndAt) >= 0) {
    esp_wifi_set_promiscuous(false);
    startAccessPoint();
    Serial.println("Varredura concluída, AP religado");
    return;
  }
  if ((int32_t)(now - nextHopAt) >= 0) {
    scanChannel = scanChannel >= MAX_CHANNEL ? 1 : scanChannel + 1;
    esp_wifi_set_channel(scanChannel, WIFI_SECOND_CHAN_NONE);
    nextHopAt = now + SCAN_DWELL_MS;
  }
}

// ===================== JSON =====================
static void jsonStr(String& out, const char* s) {
  out += '"';
  for (const char* p = s; *p; p++) {
    uint8_t c = (uint8_t)*p;
    if (c == '"' || c == '\\') { out += '\\'; out += (char)c; }
    else if (c < 0x20) { char b[7]; sprintf(b, "\\u%04x", c); out += b; }
    else out += (char)c;
  }
  out += '"';
}

static void jsonMac(String& out, const uint8_t* m) {
  char b[18];
  macToStr(m, b);
  out += '"'; out += b; out += '"';
}

static void handleData_json() {
  uint32_t now = millis();
  String o;
  o.reserve(14000);
  o += "{\"uptime\":";   o += now / 1000;
  o += ",\"mode\":\"";   o += runMode == MODE_AP ? "ap" : "scan"; o += '"';
  o += ",\"apChannel\":"; o += AP_CHANNEL;
  o += ",\"mgmt\":";     o += cntMgmt;
  o += ",\"data\":";     o += cntData;
  o += ",\"dropped\":";  o += droppedFrames;

  o += ",\"aps\":[";
  bool first = true;
  for (auto& a : aps) {
    if (!a.used) continue;
    if (!first) o += ',';
    first = false;
    o += "{\"bssid\":"; jsonMac(o, a.bssid);
    o += ",\"ssid\":";  jsonStr(o, a.ssid);
    o += ",\"hidden\":"; o += a.hidden ? "true" : "false";
    o += ",\"ch\":";    o += a.channel;
    o += ",\"sec\":";   jsonStr(o, a.sec ? a.sec : "?");
    o += ",\"rssi\":";  o += a.rssi;
    o += ",\"n\":";     o += a.frames;
    o += ",\"ago\":";   o += (now - a.lastSeen) / 1000;
    o += '}';
  }

  o += "],\"probes\":[";
  first = true;
  for (auto& p : probes) {
    if (!p.used) continue;
    if (!first) o += ',';
    first = false;
    o += "{\"mac\":";   jsonMac(o, p.mac);
    o += ",\"rand\":";  o += (p.mac[0] & 0x02) ? "true" : "false";  // bit "localmente administrado"
    o += ",\"any\":";   o += p.wildcard ? "true" : "false";
    o += ",\"ssids\":[";
    for (uint8_t i = 0; i < p.nSsids; i++) { if (i) o += ','; jsonStr(o, p.ssids[i]); }
    o += "],\"rssi\":"; o += p.rssi;
    o += ",\"ch\":";    o += p.channel;
    o += ",\"n\":";     o += p.count;
    o += ",\"ago\":";   o += (now - p.lastSeen) / 1000;
    o += '}';
  }

  o += "],\"links\":[";
  first = true;
  for (auto& l : links) {
    if (!l.used) continue;
    if (!first) o += ',';
    first = false;
    o += "{\"ta\":";    jsonMac(o, l.ta);
    o += ",\"ra\":";    jsonMac(o, l.ra);
    o += ",\"bssid\":";
    if (l.hasBssid) jsonMac(o, l.bssid); else o += "null";
    o += ",\"rssi\":";  o += l.rssi;
    o += ",\"ch\":";    o += l.channel;
    o += ",\"n\":";     o += l.frames;
    o += ",\"bytes\":"; o += l.bytes;
    o += ",\"ago\":";   o += (now - l.lastSeen) / 1000;
    o += '}';
  }
  o += "]}";

  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", o);
}

// ===================== Página web =====================
#include "page.h"

// ===================== Setup / loop =====================
void setup() {
  Serial.begin(115200);
  delay(200);
  WiFi.persistent(false);

  frameQueue = xQueueCreate(QUEUE_LEN, sizeof(RawFrame));

  startAccessPoint();

  server.on("/", []() { server.send_P(200, "text/html", PAGE); });
  server.on("/data.json", handleData_json);
  server.on("/scan", []() {
    uint32_t s = server.hasArg("s") ? server.arg("s").toInt() : 20;
    if (s < 5) s = 5;
    if (s > 120) s = 120;
    pendingScanSecs = s;
    server.send(200, "application/json", "{\"ok\":true}");
  });
  server.on("/clear", []() {
    memset(aps, 0, sizeof(aps));
    memset(probes, 0, sizeof(probes));
    memset(links, 0, sizeof(links));
    cntMgmt = cntData = 0;
    droppedFrames = 0;
    server.send(200, "application/json", "{\"ok\":true}");
  });
  server.begin();

  Serial.printf("\nAP \"%s\" (senha \"%s\") no canal %u\n", AP_SSID, AP_PASS, AP_CHANNEL);
  Serial.print("Abra no navegador: http://");
  Serial.println(WiFi.softAPIP());
}

void loop() {
  server.handleClient();

  static RawFrame f;
  for (int i = 0; i < 40 && xQueueReceive(frameQueue, &f, 0) == pdTRUE; i++) processFrame(f);

  if (pendingScanSecs && runMode == MODE_AP) {
    static uint32_t requestedAt = 0;
    if (!requestedAt) requestedAt = millis();
    if (millis() - requestedAt > 300) {  // dá tempo da resposta HTTP sair antes de derrubar o AP
      startScan(pendingScanSecs);
      pendingScanSecs = 0;
      requestedAt = 0;
    }
  }
  if (runMode == MODE_SCAN) updateScan();

  delay(1);
}
