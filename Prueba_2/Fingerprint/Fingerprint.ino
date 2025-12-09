// ESP32 + Fingerprint + MQTT (modificado)
#include <WiFi.h>
#include <PubSubClient.h>
#include <Adafruit_Fingerprint.h>
#include <ArduinoJson.h>

// -------- WiFi ----------
// const char* ssid = "INFINITUME8A3_2.4";
// const char* password = "du23PQXVfq";

const char* ssid = "iPhone (-|_|-)";
const char* password = "Siuuuuu1";

// -------- MQTT ----------
const char* mqtt_server = "broker.hivemq.com";
const int mqtt_port = 1883;
const char* mqtt_topic_from_esp = "/fingerprint/cerradura";    // ESP -> Python
const char* mqtt_topic_to_esp   = "/verificacion/cerradura";   // Python -> ESP

// -------- Fingerprint sensor ----------
#define RXD2 16
#define TXD2 17
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&Serial2);

// -------- MQTT client ----------
WiFiClient espClient;
PubSubClient mqttClient(espClient);

// -------- State ----------
enum SystemMode { VERIFICATION_MODE, ENROLLMENT_MODE, DELETE_MODE, IDLE_MODE };
SystemMode currentMode = IDLE_MODE;
uint8_t enrollmentID = 1;
bool waitingForFinger = false;

void setup() {
  Serial.begin(115200);
  setupWiFi();
  setupFingerprint();
  mqttClient.setServer(mqtt_server, mqtt_port);
  mqttClient.setCallback(mqttCallback);

  Serial.println("=== ESP32 FINGERPRINT MQTT ===");
}

void setupWiFi() {
  Serial.print("Conectando a WiFi...");
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nWiFi conectado. IP: " + WiFi.localIP().toString());
}

void setupFingerprint() {
  Serial2.begin(57600, SERIAL_8N1, RXD2, TXD2);
  finger.begin(57600);
  if (finger.verifyPassword()) {
    Serial.println("Sensor de huellas encontrado!");
  } else {
    Serial.println("Error: Sensor de huellas no encontrado");
    while (1) delay(1);
  }
}

void reconnectMQTT() {
  while (!mqttClient.connected()) {
    Serial.print("Intentando MQTT...");
    String clientId = "ESP32Fingerprint-" + String(random(0xffff), HEX);
    if (mqttClient.connect(clientId.c_str())) {
      Serial.println(" conectado");
      mqttClient.subscribe(mqtt_topic_to_esp);
    } else {
      Serial.print(" fallo rc=");
      Serial.println(mqttClient.state());
      delay(3000);
    }
  }
}

void mqttPublishJson(JsonDocument &doc) {
  if (!mqttClient.connected()) {
    reconnectMQTT();
  }
  char buffer[256];
  size_t n = serializeJson(doc, buffer);
  mqttClient.publish(mqtt_topic_from_esp, buffer, n);
  Serial.print("Publicado: ");
  Serial.println(buffer);
}

void mqttCallback(char* topic, byte* payload, unsigned int length) {
  StaticJsonDocument<256> doc;
  DeserializationError err = deserializeJson(doc, payload, length);
  if (err) {
    Serial.println("JSON invalido recibido por MQTT");
    return;
  }
  const char* cmd = doc["cmd"];
  if (!cmd) return;

  if (strcmp(cmd, "ping") == 0) {
    StaticJsonDocument<128> resp;
    resp["event"] = "pong";
    mqttPublishJson(resp);
    return;
  }

  if (strcmp(cmd, "enroll") == 0) {
    int id = doc["id"] | 1;
    if (id < 1) id = 1;
    if (id > 127) id = 127;
    enrollmentID = id;
    currentMode = ENROLLMENT_MODE;
    waitingForFinger = true;
    StaticJsonDocument<200> resp;
    resp["event"] = "status";
    resp["message"] = "enroll mode iniciado, espere colocar el dedo";
    resp["id"] = enrollmentID;
    mqttPublishJson(resp);
    return;
  }

  if (strcmp(cmd, "verify") == 0) {
    // Ejecutar una verificación puntual y publicar resultado
    uint8_t result = getFingerprintIDAndPublishOnce();
    (void)result;
    return;
  }

  if (strcmp(cmd, "verify_once_for_close") == 0) {
    // similar a verify (llamada distinta desde Python)
    uint8_t result = getFingerprintIDAndPublishOnce();
    (void)result;
    return;
  }

  if (strcmp(cmd, "delete") == 0) {
    int id = doc["id"] | 0;
    if (id >= 1 && id <= 127) {
      uint8_t p = finger.deleteModel(id);
      StaticJsonDocument<200> resp;
      resp["event"] = "delete_result";
      resp["id"] = id;
      if (p == FINGERPRINT_OK) {
        resp["status"] = "success";
        resp["message"] = "Huella eliminada";
      } else {
        resp["status"] = "error";
        resp["message"] = "Error eliminando huella";
      }
      mqttPublishJson(resp);
    } else {
      StaticJsonDocument<200> resp;
      resp["event"] = "delete_result";
      resp["status"] = "error";
      resp["message"] = "ID invalido";
      mqttPublishJson(resp);
    }
    return;
  }
}

// ---------- Fingerprint helpers ----------

uint8_t getImageBlocking() {
  uint8_t p = finger.getImage();
  unsigned long start = millis();
  while (p == FINGERPRINT_NOFINGER && (millis() - start) < 15000) {
    p = finger.getImage();
    delay(100);
  }
  return p;
}

uint8_t getFingerprintIDAndPublishOnce() {
  // intenta leer una huella y publicar resultado
  uint8_t p = getImageBlocking();
  StaticJsonDocument<200> resp;
  resp["event"] = "verify_result";

  if (p != FINGERPRINT_OK) {
    resp["status"] = "notfound";
    resp["message"] = "No se detectó dedo o error capturando imagen";
    mqttPublishJson(resp);
    return p;
  }

  p = finger.image2Tz();
  if (p != FINGERPRINT_OK) {
    resp["status"] = "error";
    resp["message"] = "Error en image2Tz";
    mqttPublishJson(resp);
    return p;
  }

  p = finger.fingerFastSearch();
  if (p == FINGERPRINT_OK) {
    resp["status"] = "found";
    resp["id"] = finger.fingerID;
    resp["confidence"] = finger.confidence;
    mqttPublishJson(resp);
    return FINGERPRINT_OK;
  } else if (p == FINGERPRINT_NOTFOUND) {
    resp["status"] = "notfound";
    mqttPublishJson(resp);
    return FINGERPRINT_NOTFOUND;
  } else {
    resp["status"] = "error";
    resp["message"] = "Error buscando huella";
    mqttPublishJson(resp);
    return p;
  }
}

uint8_t enrollFingerprint(uint8_t id) {
  int p = -1;
  Serial.println("Coloque el dedo en el sensor para enrollar (1)...");

  // primer pulso
  p = getImageBlocking();
  if (p != FINGERPRINT_OK) {
    Serial.println("Error capturando primera imagen");
    return p;
  }
  p = finger.image2Tz(1);
  if (p != FINGERPRINT_OK) {
    Serial.println("Error procesando primera imagen");
    return p;
  }

  Serial.println("Retire el dedo...");
  delay(1500);
  // esperar a que no haya dedo
  unsigned long start = millis();
  while (finger.getImage() != FINGERPRINT_NOFINGER && (millis()-start) < 5000) {
    delay(100);
  }

  Serial.println("Coloque el dedo nuevamente para la segunda captura...");
  p = getImageBlocking();
  if (p != FINGERPRINT_OK) {
    Serial.println("Error capturando segunda imagen");
    return p;
  }
  p = finger.image2Tz(2);
  if (p != FINGERPRINT_OK) {
    Serial.println("Error procesando segunda imagen");
    return p;
  }

  p = finger.createModel();
  if (p != FINGERPRINT_OK) {
    Serial.println("Error creando modelo");
    return p;
  }

  p = finger.storeModel(id);
  if (p != FINGERPRINT_OK) {
    Serial.println("Error guardando modelo");
    return p;
  }

  Serial.println("Huella enrollada con ID: " + String(id));
  return FINGERPRINT_OK;
}

// ---------- Loop principal ----------
void loop() {
  if (!mqttClient.connected()) reconnectMQTT();
  mqttClient.loop();

  // si estamos en modo enroll y esperando dedo: ejecutar enrolamiento
  if (currentMode == ENROLLMENT_MODE && waitingForFinger) {
    StaticJsonDocument<256> respStatus;
    respStatus["event"] = "status";
    respStatus["message"] = "Iniciando enrolamiento, coloque el dedo";
    respStatus["id"] = enrollmentID;
    mqttPublishJson(respStatus);

    uint8_t res = enrollFingerprint(enrollmentID);
    StaticJsonDocument<256> resp;
    resp["event"] = "enroll_result";
    resp["id"] = enrollmentID;
    if (res == FINGERPRINT_OK) {
      resp["status"] = "success";
      resp["message"] = "Huella enrollada";
      mqttPublishJson(resp);
      enrollmentID++;
      if (enrollmentID > 127) enrollmentID = 1;
    } else {
      resp["status"] = "error";
      resp["message"] = "Error durante enrolamiento";
      mqttPublishJson(resp);
    }

    waitingForFinger = false;
    currentMode = IDLE_MODE;
  }

  delay(50);
}
