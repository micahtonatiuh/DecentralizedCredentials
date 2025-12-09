import json
import time
import threading
from datetime import datetime

import paho.mqtt.client as mqtt
from web3 import Web3

# ==================== CONFIGURACIÓN DE CONEXION====================

# ---------- Configuración Blockchain -----------

w3 = Web3(Web3.HTTPProvider('https://sepolia.infura.io/v3/--your-infura-project-id-')) # REEMPLAZA con tu URL de nodo Ethereum
info = json.load(open('AccessControl1.json'))

caller = '-' # REEMPLAZA  con la dirección de la cuenta caller
private_key = '-' # REEMPLAZA  con la Llave privada de la cuenta caller
contract_address = '-' # REEMPLAZA  con la Dirección del contrato desplegado
checksum_address = Web3.to_checksum_address(contract_address)
contract = w3.eth.contract(address=checksum_address, abi=info)

# ---------- Configuración MQTT -----------
MQTT_BROKER = "broker.hivemq.com"
MQTT_PORT = 1883
TOPIC_TO_ESP = "/verificacion/cerradura"   # Python -> ESP32 (comandos)
TOPIC_FROM_ESP = "/fingerprint/cerradura"  # ESP32 -> Python (resultados, eventos)

client = mqtt.Client()

# Para sincronizar respuesta esperada del ESP32
last_event = {}
event_lock = threading.Lock()
event_cond = threading.Condition(lock=event_lock)

# Timeout global en segundos para operaciones con ESP
ESP_TIMEOUT = 30

# ---------- Callbacks MQTT -----------
def on_connect(client, userdata, flags, rc):
    print("MQTT conectado con rc=", rc)
    client.subscribe(TOPIC_FROM_ESP)
    # Indicar al ESP32 que estamos listos (opcional)
    client.publish(TOPIC_TO_ESP, json.dumps({"cmd":"ping"}))

def on_message(client, userdata, msg):
    payload = msg.payload.decode()
    try:
        data = json.loads(payload)
    except:
        print("Mensaje MQTT no JSON recibido:", payload)
        return

    # Guardar último evento y avisar a hilos que esperan
    with event_cond:
        last_event.clear()
        last_event.update(data)
        event_cond.notify_all()

client.on_connect = on_connect
client.on_message = on_message

# ---------- Funciones del contrato (registrar, eliminar, consultar) -----------

def registrar_usuario(nombre, area, puesto, fingerprint_id_str):
    """
    Registra un nuevo usuario en la blockchain.
    Usa el hash keccak del fingerprint_id_str como identificador único (bytes32).
    Compatible con contrato: registrarUsuario(bytes32,string,string,string)
    """
    try:
        print("\n⏳ Registrando usuario en la blockchain...")

        # Obtener nonce del remitente
        nonce = w3.eth.get_transaction_count(caller)

        # Convertir el ID de huella a hash (bytes32)
        idFingerprint = w3.keccak(text=fingerprint_id_str)

        # Construir transacción
        txn = contract.functions.registrarUsuario(
            idFingerprint,  # bytes32
            nombre,         # string
            area,           # string
            puesto          # string
        ).build_transaction({
            'chainId': w3.eth.chain_id,
            'gas': 500000,
            'gasPrice': w3.eth.gas_price,
            'nonce': nonce,
        })

        # Firmar transacción
        signed_txn = w3.eth.account.sign_transaction(txn, private_key)

        # Enviar transacción
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        print(f"📤 Transacción enviada: {tx_hash.hex()}")
        print("⏳ Esperando confirmación...")

        # Esperar confirmación
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

        # Verificar resultado
        if receipt.status == 1:
            print("\n" + "="*60)
            print("✅ USUARIO REGISTRADO EXITOSAMENTE EN BLOCKCHAIN")
            print("="*60)
            print(f"Fingerprint ID (texto): {fingerprint_id_str}")
            print(f"Hash (idFingerprint bytes32): {idFingerprint.hex()}")
            print(f"Nombre: {nombre}")
            print(f"Área: {area}")
            print(f"Puesto: {puesto}")
            print(f"Bloque: {receipt.blockNumber} | Gas usado: {receipt.gasUsed}")
            print(f"Fecha local: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print("="*60)
            return True
        else:
            print("\n❌ Error: la transacción falló en la red blockchain.")
            return False

    except Exception as e:
        print(f"\n❌ Error al registrar usuario: {e}")
        return False


def verificar_acceso_offline_by_fingerprint_id(fingerprint_id_str):
    try:
        print("\n🔍 Verificando acceso en blockchain...")

        # Convertir el ID textual de la huella a bytes32
        idFingerprint = w3.keccak(text=fingerprint_id_str)

        # Consultar si el usuario existe
        existe = contract.functions.usuarioExiste(idFingerprint).call()

        if not existe:
            print("🔒 ACCESO DENEGADO - No se encontró el ID de huella en blockchain.")
            return False, None

        # Si existe, obtener información del usuario
        usuario = contract.functions.obtenerUsuario(idFingerprint).call()

        # usuario = (bytes32 idFingerprint, string nombre, string area, string puesto, uint fechaRegistro)
        print("\n" + "="*60)
        print("✅ ACCESO AUTORIZADO - Usuario encontrado en blockchain")
        print("="*60)
        print(f"Fingerprint ID (texto): {fingerprint_id_str}")
        print(f"Hash (idFingerprint bytes32): {idFingerprint.hex()}")
        print(f"Nombre: {usuario[1]}")
        print(f"Área: {usuario[2]}")
        print(f"Puesto: {usuario[3]}")
        fecha_registro = datetime.fromtimestamp(usuario[4])
        print(f"Fecha de registro: {fecha_registro.strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*60)

        return True, usuario

    except Exception as e:
        print(f"\n❌ Error en verificación offline: {e}")
        return False, None


def eliminar_usuario(fingerprint_id_str):
    """
    Elimina usuario en blockchain mediante su hash de huella digital (bytes32).
    """
    try:
        print(f"\n⏳ Eliminando usuario con fingerprint {fingerprint_id_str} en blockchain...")
        nonce = w3.eth.get_transaction_count(caller)
        idFingerprint = w3.keccak(text=fingerprint_id_str)

        txn = contract.functions.eliminarUsuario(idFingerprint).build_transaction({
            'chainId': w3.eth.chain_id,
            'gas': 300000,
            'gasPrice': w3.eth.gas_price,
            'nonce': nonce,
        })

        signed_txn = w3.eth.account.sign_transaction(txn, private_key)
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

        if receipt.status == 1:
            print("✅ Usuario eliminado en blockchain.")
            return True
        else:
            print("❌ Transacción falló.")
            return False
    except Exception as e:
        print("❌ No fue posible eliminar en blockchain:", e)
        return False


def consultar_usuario(user_id):
    try:
        id_bytes32 = Web3.keccak(text=str(user_id))

        print(f"\n⏳ Consultando usuario ID {user_id}...")
        usuario = contract.functions.obtenerUsuario(id_bytes32).call()

        # El contrato devuelve: (bytes32 idFingerprint, string nombre, string area, string puesto, uint256 fechaRegistro)
        id_fingerprint_bytes32 = usuario[0]
        id_fingerprint_hex = id_fingerprint_bytes32.hex()
        nombre = usuario[1]
        area = usuario[2]
        puesto = usuario[3]
        fecha_registro = datetime.fromtimestamp(usuario[4])

        print("\n" + "="*60)
        print("INFORMACIÓN DEL USUARIO")
        print("="*60)
        print(f"ID original (entero): {user_id}")
        print(f"ID fingerprint (bytes32): {id_bytes32.hex()}")
        print(f"Nombre: {usuario[1]}")
        print(f"Área: {usuario[2]}")
        print(f"Puesto: {usuario[3]}")
        print(f"Fecha de registro: {fecha_registro.strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*60)

        return usuario
    except Exception as e:
        print("Error al consultar usuario:", e)
        return None



def listar_usuarios():
    try:
        total = contract.functions.obtenerTotalUsuarios().call()
        if total == 0:
            print("No hay usuarios.")
            return
        print(f"\nUsuarios registrados: {total}")
        for i in range(1, total + 1):
            try:
                # Convertir ID entero a bytes32
                id_bytes32 = Web3.keccak(text=str(i))
                usuario = contract.functions.obtenerUsuario(id_bytes32).call()
                fecha = datetime.fromtimestamp(usuario[4]).strftime('%Y-%m-%d %H:%M')
                print(f"[{i}] {usuario[1]} | Área: {usuario[2]} | Puesto: {usuario[3]} | Fecha: {fecha} | ID bytes32: {id_bytes32.hex()}")
            except Exception as e:
                print(f"[{i}] Usuario no disponible o error:", e)
    except Exception as e:
        print("Error al listar usuarios:", e)


def obtener_estadisticas():
    try:
        total = contract.functions.obtenerTotalUsuarios().call()
        balance = w3.from_wei(w3.eth.get_balance(caller), 'ether')
        print("\n" + "="*60)
        print("ESTADÍSTICAS")
        print(f"Total usuarios: {total}")
        print(f"Balance cuenta {caller}: {balance} ETH")
        print("="*60)
        return total
    except Exception as e:
        print("Error:", e)
        return None

# ---------- Funciones de comunicación con ESP vía MQTT ----------

def mqtt_publish_command(command_dict):
    payload = json.dumps(command_dict)
    client.publish(TOPIC_TO_ESP, payload)
    print(">> MQTT enviado a ESP:", payload)

def wait_for_event(expected_event=None, timeout=ESP_TIMEOUT):
    """
    Espera a que llegue un mensaje JSON desde el ESP y lo devuelve.
    Si expected_event es una clave que debe existir en la respuesta (ej. 'event': 'enroll_result'),
    valida que coincida. Retorna dict o None si timeout.
    """
    deadline = time.time() + timeout
    with event_cond:
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            event_cond.wait(timeout=remaining)
            # llegó algo
            ev = dict(last_event)  # copia
            if not ev:
                continue
            if expected_event:
                if ev.get('event') == expected_event:
                    return ev
                else:
                    # si no coincide, seguir esperando (podría venir otro mensaje)
                    continue
            else:
                return ev

# ---------- Flujos de alto nivel: enroll, verify, delete ----------

def enroll_workflow(nombre, area, puesto, chosen_id):
    print(f"\nIniciando enrolamiento de huella ID={chosen_id} para {nombre}")
    mqtt_publish_command({"cmd": "enroll", "id": chosen_id})

    ev = wait_for_event(expected_event="enroll_result", timeout=ESP_TIMEOUT)
    if ev is None:
        print("⏱️ Timeout: no se recibió respuesta del ESP")
        return False

    if ev.get("status") == "success":
        fingerprint_id_str = str(ev.get("id"))
        if registrar_usuario(nombre, area, puesto, fingerprint_id_str):
            print("✅ Enrolamiento y registro completados correctamente.")
            return True
    print("❌ Enrolamiento falló.")
    return False

def verify_workflow():
    """
    Pide al ESP que verifique huella; ESP devuelve id si encontró; luego verificamos en blockchain.
    Si coincide, publicamos a un tercer tópico (por ejemplo: '/resultado/cerradura') mensaje de apertura.
    """
    third_topic = "/resultado/cerradura"
    print("\nIniciando verificación de huella (pedir al ESP)...")
    mqtt_publish_command({"cmd":"verify"})

    ev = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
    if ev is None:
        print("⏱️ Timeout: no se recibió respuesta de verificación del ESP")
        return False

    status = ev.get("status")
    fid = ev.get("id", None)
    print("Respuesta ESP:", ev)

    if status == "found" and fid is not None:
        # segunda verificación en blockchain
        fingerprint_id_str = str(fid)
        ok, usuario = verificar_acceso_offline_by_fingerprint_id(fingerprint_id_str)
        if ok:
            print("\n✅ VERIFICACIÓN EXITOSA: abriendo candado")
            client.publish(third_topic, "Verificacion exitosa, candado abierto")
            # Pedir al usuario que vuelva a colocar su huella para cerrar:
            print("\nAhora espere a que la misma persona coloque su huella para cerrar el candado.")
            # Esperar nueva verificación para cerrar (simple: pedimos verify otra vez)
            mqtt_publish_command({"cmd":"verify_once_for_close"})
            ev2 = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
            if ev2 and ev2.get("status") == "found" and ev2.get("id") == fid:
                print("✅ Huella coincidente - cerradura cerrada")
                client.publish(third_topic, "Cerradura cerrada")
            else:
                print("⚠️ No se pudo cerrar la cerradura con la misma huella.")
            return True
        else:
            print("🔒 Huella no registrada en blockchain.")
            return False
    elif status == "notfound":
        print("🔒 Huella no reconocida por el ESP.")
        return False
    else:
        print("Respuesta inesperada del ESP:", ev)
        return False

def delete_workflow(fingerprint_id_int):
    print(f"\nSolicitando borrado de huella ID {fingerprint_id_int} en ESP...")
    mqtt_publish_command({"cmd": "delete", "id": fingerprint_id_int})
    ev = wait_for_event(expected_event="delete_result", timeout=ESP_TIMEOUT)
    if ev and ev.get("status") == "success":
        fingerprint_id_str = str(fingerprint_id_int)
        eliminar_usuario(fingerprint_id_str)
    else:
        print("❌ Error al eliminar en ESP o no hubo confirmación.")

# ---------- Menú y flujo principal ----------

def menu():
    while True:
        print("\n" + "="*60)
        print("SISTEMA DE CERRADURA ELECTRÓNICA (HUELLA + BLOCKCHAIN)")
        print("="*60)
        print("1. Registrar nuevo usuario (enrolar huella)")
        print("2. Verificar acceso por huella (abrir/cerrar candado)")
        print("3. Eliminar huella (ESP + blockchain)")
        print("4. Consultar usuario por ID (blockchain)")
        print("5. Listar usuarios (blockchain)")
        print("6. Obtener estadísticas")
        print("7. Salir")
        print("="*60)
        opt = input("Seleccione una opción: ").strip()

        if opt == "1":
            nombre = input("Nombre completo: ").strip()
            area = input("Área: ").strip()
            puesto = input("Puesto: ").strip()
            try:
                chosen_id = int(input("Elija un ID de huella para el enrolamiento (1-100): ").strip())
            except:
                print("ID inválido")
                continue
            if all([nombre, area, puesto]):
                enroll_workflow(nombre, area, puesto, chosen_id)
            else:
                print("Todos los campos son obligatorios.")
        elif opt == "2":
            verify_workflow()
        elif opt == "3":
            try:
                fid = int(input("Ingrese ID de huella a eliminar (1-100): ").strip())
            except:
                print("ID inválido")
                continue
            delete_workflow(fid)
        elif opt == "4":
            try:
                uid = int(input("Ingrese ID de usuario a consultar: ").strip())
                consultar_usuario(uid)
            except Exception as e:
                print("Error:", e)
        elif opt == "5":
            listar_usuarios()
        elif opt == "6":
            obtener_estadisticas()
        elif opt == "7":
            print("Saliendo...")
            break
        else:
            print("Opción inválida.")

        input("\nPresione ENTER para continuar...")

# ---------- Inicio ----------
if __name__ == "__main__":
    # Conexión Web3
    if not w3.is_connected():
        print("No conectado a la red. Revisa tu provider.")
        exit(1)

    # Conectar MQTT
    client.connect(MQTT_BROKER, MQTT_PORT, 60)
    client.loop_start()
    # Esperar a conexión y subscripción
    time.sleep(1)
    # Iniciar menú
    menu()
    client.loop_stop()
    client.disconnect()
