// ESP32 + Fingerprint + MQTT + LCD 16x2
#include <WiFi.h>
#include <PubSubClient.h>
#include <Adafruit_Fingerprint.h>
#include <ArduinoJson.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>

// -------- WiFi ----------
const char* ssid = "iPhone (-|_|-)";
const char* password = "Siuuuuu1";

// const char* ssid = "INFINITUME8A3_2.4";
// const char* password = "du23PQXVfq";

// const char* ssid = "Totalplay-449D";
// const char* password = "449DDE9EMg9AJppV";

// -------- MQTT ----------
const char* mqtt_server = "broker.hivemq.com";
const int mqtt_port = 1883;
const char* mqtt_topic_from_esp = "/fingerprint/cerradura";    // ESP -> Python
const char* mqtt_topic_to_esp   = "/verificacion/cerradura";   // Python -> ESP

// -------- Fingerprint sensor ----------
#define RXD2 16
#define TXD2 17
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&Serial2);

// -------- LCD 16x2 (I2C) ----------
// Pines: SDA = 21, SCL = 22
LiquidCrystal_I2C lcd(0x27, 16, 2);  // Dirección 0x27, 16 columnas, 2 filas

// -------- MQTT client ----------
WiFiClient espClient;
PubSubClient mqttClient(espClient);

// -------- State ----------
enum SystemMode { VERIFICATION_MODE, ENROLLMENT_MODE, DELETE_MODE, IDLE_MODE };
SystemMode currentMode = IDLE_MODE;
uint8_t enrollmentID = 1;
bool waitingForFinger = false;

// -------- LCD helper functions ----------
void lcdInit() {
  Wire.begin(21, 22);  // SDA=21, SCL=22
  lcd.init();
  lcd.backlight();
  lcdPrintLine1("CERRADURA");
  lcdPrintLine2("INICIANDO...");
  delay(2000);
  lcd.clear();
}

void lcdClear() {
  lcd.clear();
}

void lcdPrintLine1(const char* text) {
  lcd.setCursor(0, 0);
  lcd.print("                ");  // Limpiar línea
  lcd.setCursor(0, 0);
  lcd.print(text);
}

void lcdPrintLine2(const char* text) {
  lcd.setCursor(0, 1);
  lcd.print("                ");  // Limpiar línea
  lcd.setCursor(0, 1);
  lcd.print(text);
}

void lcdPrintBoth(const char* line1, const char* line2) {
  lcdPrintLine1(line1);
  lcdPrintLine2(line2);
}

void lcdShowWiFiStatus() {
  if (WiFi.status() == WL_CONNECTED) {
    lcdPrintBoth("WiFi OK", "MQTT Conectando");
  } else {
    lcdPrintBoth("WiFi", "Desconectado");
  }
}

void lcdShowMQTTStatus() {
  if (mqttClient.connected()) {
    lcdPrintBoth("MQTT OK", "Sistema Listo");
  } else {
    lcdPrintBoth("MQTT", "No conectado");
  }
}

void lcdShowEnrollmentMode(uint8_t id) {
  String line2 = "ID: " + String(id);
  lcdPrintBoth("ENROLANDO", line2.c_str());
}

void lcdShowPlaceFinger() {
  lcdPrintBoth("COLOQUE DEDO", "En el sensor");
}

void lcdShowRemoveFinger() {
  lcdPrintBoth("RETIRE DEDO", "");
}

void lcdShowSecondCapture(uint8_t count) {
  String line2 = "Captura " + String(count);
  lcdPrintBoth("COLOQUE DE NUEVO", line2.c_str());
}

void lcdShowVerificationMode() {
  lcdPrintBoth("VERIFICACION", "Ponga su dedo");
}

void lcdShowFingerprintFound(uint8_t id, uint8_t confidence) {
  String line1 = "ACCESO EXITOSO";
  String line2 = "ID: " + String(id) + " C:" + String(confidence);
  lcdPrintBoth(line1.c_str(), line2.c_str());
}

void lcdShowFingerprintNotFound() {
  lcdPrintBoth("ACCESO DENEGADO", "Huella no encontr");
}

void lcdShowCredentialValid(uint8_t daysRemaining) {
  String line1 = "CREDENCIAL OK";
  String line2 = "Valida " + String(daysRemaining) + " dias";
  lcdPrintBoth(line1.c_str(), line2.c_str());
}

void lcdShowCredentialExpired() {
  lcdPrintBoth("CREDENCIAL", "EXPIRADA");
}

void lcdShowVerifyingCredential() {
  lcdPrintBoth("VERIFICANDO", "Credencial...");
}

void lcdShowCredentialNotFound() {
  lcdPrintBoth("SIN CREDENCIAL", "Acceso Biometrico");
}

void lcdShowError(const char* error) {
  lcdPrintBoth("ERROR", error);
}

void lcdShowSuccess(const char* msg) {
  lcdPrintBoth("EXITOSO", msg);
}

void lcdShowWaiting() {
  lcdPrintBoth("ESPERANDO", "comando...");
}

void setup() {
  Serial.begin(115200);
  lcdInit();
  setupWiFi();
  lcdShowWiFiStatus();
  delay(2000);
  
  setupFingerprint();
  mqttClient.setServer(mqtt_server, mqtt_port);
  mqttClient.setCallback(mqttCallback);

  Serial.println("=== ESP32 FINGERPRINT MQTT LCD ===");
  lcdShowWaiting();
}

void setupWiFi() {
  Serial.print("Conectando a WiFi...");
  lcdPrintBoth("WiFi", "Conectando...");
  WiFi.begin(ssid, password);
  
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {
    delay(500);
    Serial.print(".");
    attempts++;
  }
  
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\nWiFi conectado. IP: " + WiFi.localIP().toString());
    lcdPrintBoth("WiFi OK", WiFi.localIP().toString().c_str());
  } else {
    Serial.println("\nError conectando WiFi");
    lcdShowError("WiFi no conectado");
  }
  delay(2000);
}

void setupFingerprint() {
  Serial2.begin(57600, SERIAL_8N1, RXD2, TXD2);
  finger.begin(57600);
  if (finger.verifyPassword()) {
    Serial.println("Sensor de huellas encontrado!");
    lcdPrintBoth("Sensor OK", "Inicializando");
  } else {
    Serial.println("Error: Sensor de huellas no encontrado");
    lcdShowError("Sensor no encontr");
    while (1) delay(1);
  }
  delay(2000);
}

void reconnectMQTT() {
  while (!mqttClient.connected()) {
    Serial.print("Intentando MQTT...");
    lcdPrintBoth("MQTT", "Conectando...");
    
    String clientId = "ESP32Fingerprint-" + String(random(0xffff), HEX);
    if (mqttClient.connect(clientId.c_str())) {
      Serial.println(" conectado");
      lcdShowMQTTStatus();
      mqttClient.subscribe(mqtt_topic_to_esp);
    } else {
      Serial.print(" fallo rc=");
      Serial.println(mqttClient.state());
      lcdShowError("MQTT error");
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
    lcdShowError("JSON invalido");
    return;
  }
  const char* cmd = doc["cmd"];
  if (!cmd) return;

  if (strcmp(cmd, "ping") == 0) {
    StaticJsonDocument<128> resp;
    resp["event"] = "pong";
    mqttPublishJson(resp);
    lcdShowWaiting();
    return;
  }

  if (strcmp(cmd, "enroll") == 0) {
    int id = doc["id"] | 1;
    if (id < 1) id = 1;
    if (id > 127) id = 127;
    enrollmentID = id;
    currentMode = ENROLLMENT_MODE;
    waitingForFinger = true;
    lcdShowEnrollmentMode(enrollmentID);
    
    StaticJsonDocument<200> resp;
    resp["event"] = "status";
    resp["message"] = "enroll mode iniciado, espere colocar el dedo";
    resp["id"] = enrollmentID;
    mqttPublishJson(resp);
    return;
  }

  if (strcmp(cmd, "verify") == 0) {
    // Ahora incluye proof type para credenciales
    lcdShowVerificationMode();
    // MODIFICADO: Pasamos el proof type en el evento
    // El ESP enviará "proofType": "BIOMETRIC_WITH_CREDENTIAL"
    uint8_t result = getFingerprintIDAndPublishOnce();
    (void)result;
    return;
  }

  if (strcmp(cmd, "verify_once_for_close") == 0) {
    lcdPrintBoth("CIERRE", "Ponga su dedo");
    // IGUAL: similar a verify pero para cerrar
    uint8_t result = getFingerprintIDAndPublishOnce();
    (void)result;
    return;
  }

  if (strcmp(cmd, "delete") == 0) {
    int id = doc["id"] | 0;
    if (id >= 1 && id <= 127) {
      String lcdMsg = "ID: " + String(id);
      lcdPrintBoth("ELIMINANDO", lcdMsg.c_str());
      uint8_t p = finger.deleteModel(id);
      StaticJsonDocument<200> resp;
      resp["event"] = "delete_result";
      resp["id"] = id;
      if (p == FINGERPRINT_OK) {
        resp["status"] = "success";
        resp["message"] = "Huella eliminada";
        lcdShowSuccess("Eliminada");
      } else {
        resp["status"] = "error";
        resp["message"] = "Error eliminando huella";
        lcdShowError("Error eliminar");
      }
      mqttPublishJson(resp);
    } else {
      StaticJsonDocument<200> resp;
      resp["event"] = "delete_result";
      resp["status"] = "error";
      resp["message"] = "ID invalido";
      mqttPublishJson(resp);
      lcdShowError("ID invalido");
    }
    delay(2000);
    lcdShowWaiting();
    return;
  }

  if (strcmp(cmd, "credential_status") == 0) {
    // Comando para mostrar estado de credencial en LCD
    // Esperado: {"cmd": "credential_status", "status": "valid", "days": 350}
    
    const char* cred_status = doc["status"] | "unknown";
    
    if (strcmp(cred_status, "valid") == 0) {
      int daysRemaining = doc["days"] | 0;
      lcdShowCredentialValid(daysRemaining);
    } else if (strcmp(cred_status, "expired") == 0) {
      lcdShowCredentialExpired();
    } else if (strcmp(cred_status, "notfound") == 0) {
      lcdShowCredentialNotFound();
    } else {
      lcdShowWaiting();
    }
    
    delay(3000);
    lcdShowWaiting();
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
    lcdShowFingerprintNotFound();
    mqttPublishJson(resp);
    delay(2000);
    lcdShowWaiting();
    return p;
  }

  p = finger.image2Tz();
  if (p != FINGERPRINT_OK) {
    resp["status"] = "error";
    resp["message"] = "Error en image2Tz";
    lcdShowError("Error procesando");
    mqttPublishJson(resp);
    delay(2000);
    lcdShowWaiting();
    return p;
  }

  p = finger.fingerFastSearch();
  if (p == FINGERPRINT_OK) {
    resp["status"] = "found";
    resp["id"] = finger.fingerID;
    resp["confidence"] = finger.confidence;

    // NUEVO: Indicar que se está verificando credencial
    lcdShowVerifyingCredential();
    delay(1000);  // Pequeña pausa para que se vea

    // NUEVO: Agregar tipo de proof para credenciales
    resp["proofType"] = "BIOMETRIC_WITH_CREDENTIAL";

    lcdShowFingerprintFound(finger.fingerID, finger.confidence);
    mqttPublishJson(resp);
    delay(2000);
    lcdShowWaiting();
    return FINGERPRINT_OK;

  } else if (p == FINGERPRINT_NOTFOUND) {
    resp["status"] = "notfound";
    lcdShowFingerprintNotFound();
    mqttPublishJson(resp);
    delay(2000);
    lcdShowWaiting();
    return FINGERPRINT_NOTFOUND;

  } else {
    resp["status"] = "error";
    resp["message"] = "Error buscando huella";
    lcdShowError("Error busqueda");
    mqttPublishJson(resp);
    delay(2000);
    lcdShowWaiting();
    return p;
  }
}

uint8_t enrollFingerprint(uint8_t id) {
  int p = -1;
  Serial.println("Coloque el dedo en el sensor para enrollar (1)...");
  lcdShowPlaceFinger();

  // primer pulso
  p = getImageBlocking();
  if (p != FINGERPRINT_OK) {
    Serial.println("Error capturando primera imagen");
    lcdShowError("Error captura 1");
    delay(2000);
    return p;
  }
  p = finger.image2Tz(1);
  if (p != FINGERPRINT_OK) {
    Serial.println("Error procesando primera imagen");
    lcdShowError("Error proceso 1");
    delay(2000);
    return p;
  }

  Serial.println("Retire el dedo...");
  lcdShowRemoveFinger();
  delay(1500);
  
  // esperar a que no haya dedo
  unsigned long start = millis();
  while (finger.getImage() != FINGERPRINT_NOFINGER && (millis()-start) < 5000) {
    delay(100);
  }

  Serial.println("Coloque el dedo nuevamente para la segunda captura...");
  lcdShowSecondCapture(2);
  p = getImageBlocking();
  if (p != FINGERPRINT_OK) {
    Serial.println("Error capturando segunda imagen");
    lcdShowError("Error captura 2");
    delay(2000);
    return p;
  }
  p = finger.image2Tz(2);
  if (p != FINGERPRINT_OK) {
    Serial.println("Error procesando segunda imagen");
    lcdShowError("Error proceso 2");
    delay(2000);
    return p;
  }

  p = finger.createModel();
  if (p != FINGERPRINT_OK) {
    Serial.println("Error creando modelo");
    lcdShowError("Error modelo");
    delay(2000);
    return p;
  }

  p = finger.storeModel(id);
  if (p != FINGERPRINT_OK) {
    Serial.println("Error guardando modelo");
    lcdShowError("Error guardando");
    delay(2000);
    return p;
  }

  Serial.println("Huella enrollada con ID: " + String(id));
  lcdShowSuccess("Enrollada");
  delay(2000);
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
    lcdShowWaiting();
  }

  delay(50);
}