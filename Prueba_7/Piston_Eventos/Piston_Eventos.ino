#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h> // Necesario para leer los mensajes JSON

// Pines de relés
int releExtend = 5;   // IN1 (extiende)
int releRetract = 18; // IN2 (retrae)

// Credenciales WiFi
const char* ssid = "iPhone (-|_|-)";
const char* password = "Siuuuuu1";

// 🔹 Broker MQTT
const char* mqtt_server = "broker.hivemq.com"; // o tu broker local/AWS
const int mqtt_port = 1883;
const char* mqtt_topic = "/resultado/cerradura"; // Tópico al que te suscribes

WiFiClient espClient;
PubSubClient client(espClient);

// ===========================
// Conexión WiFi
// ===========================
void setup_wifi() {
  Serial.print("Conectando a WiFi: ");
  Serial.println(ssid);
  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("\n✅ Conectado a WiFi");
  Serial.print("IP: ");
  Serial.println(WiFi.localIP());
}

// ===========================
// Callback MQTT (recibe mensajes)
// ===========================
void callback(char* topic, byte* payload, unsigned int length) {
  Serial.print("\n📩 Mensaje recibido en ");
  Serial.println(topic);

  // Convertimos el payload a un String
  String jsonStr;
  for (unsigned int i = 0; i < length; i++) {
    jsonStr += (char)payload[i];
  }

  Serial.print("Contenido: ");
  Serial.println(jsonStr);

  // Parsear JSON
  StaticJsonDocument<512> doc;
  DeserializationError error = deserializeJson(doc, jsonStr);

  if (error) {
    Serial.print("❌ Error al parsear JSON: ");
    Serial.println(error.f_str());
    return;
  }

  // Leer el valor de "evento"
  const char* evento = doc["evento"];
  Serial.print("Evento detectado: ");
  Serial.println(evento);

  // ===========================
  // 🔹 Acciones según el evento
  // ===========================
  if (strcmp(evento, "candado_abierto") == 0) {
    // EXTENDER
    digitalWrite(releExtend, LOW);
    digitalWrite(releRetract, HIGH);
    Serial.println("Actuador RETRAYENDO...");
  } 
  else if (strcmp(evento, "candado_cerrado") == 0) {
    // RETRAER
    digitalWrite(releExtend, HIGH);
    digitalWrite(releRetract, LOW);
    Serial.println("Actuador EXTENDIENDO...");
  } 
  else {
    // DETENER si llega algo inesperado
    digitalWrite(releExtend, LOW);
    digitalWrite(releRetract, LOW);
    Serial.println("Evento desconocido, actuador detenido.");
  }
}

// ===========================
// Reconexión MQTT
// ===========================
void reconnect() {
  while (!client.connected()) {
    Serial.print("Intentando conexión MQTT...");
    if (client.connect("ESP32_Cerradura")) {
      Serial.println("✅ Conectado a broker MQTT");
      client.subscribe(mqtt_topic);
      Serial.print("📡 Suscrito a: ");
      Serial.println(mqtt_topic);
    } else {
      Serial.print("❌ Error, rc=");
      Serial.print(client.state());
      Serial.println(" — Reintentando en 5s");
      delay(5000);
    }
  }
}

// ===========================
// Setup
// ===========================
void setup() {
  Serial.begin(115200);

  pinMode(releExtend, OUTPUT);
  pinMode(releRetract, OUTPUT);

  // Relés apagados al inicio
  digitalWrite(releExtend, LOW);
  digitalWrite(releRetract, LOW);

  setup_wifi();

  client.setServer(mqtt_server, mqtt_port);
  client.setCallback(callback);
}

// ===========================
// Loop principal
// ===========================
void loop() {
  if (!client.connected()) {
    reconnect();
  }
  client.loop();
}