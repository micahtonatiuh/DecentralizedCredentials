import json
import time
import threading
from datetime import datetime

import paho.mqtt.client as mqtt
from web3 import Web3

# ==================== CONFIGURACIÓN DE CONEXION====================

# ---------- Configuración Blockchain -----------

w3 = Web3(Web3.HTTPProvider('https://sepolia.infura.io/v3/--your-infura-project-id-')) # REEMPLAZA con tu URL de nodo Ethereum
info = json.load(open('AccessControl2.json'))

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

def registrar_usuario(nombre, area, puesto, fingerprint_id_str, user_id):
    """
    Registra un nuevo usuario en la blockchain.
    Args:
        nombre: Nombre del usuario
        area: Área del usuario
        puesto: Puesto del usuario
        fingerprint_id_str: ID de la huella (se convertirá a bytes32)
        user_id: ID numérico único del usuario (1-100, etc.)
    """
    try:
        print("\n⏳ Registrando usuario en la blockchain...")

        # Obtener nonce del remitente
        nonce = w3.eth.get_transaction_count(caller)

        # Convertir el ID de huella a hash (bytes32)
        idFingerprint = w3.keccak(text=fingerprint_id_str)

        # Construir transacción con los 5 parámetros requeridos
        txn = contract.functions.registrarUsuario(
            user_id,            # uint256 _id
            idFingerprint,      # bytes32 _idFingerprint
            nombre,             # string _nombre
            area,               # string _area
            puesto              # string _puesto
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
            print(f"ID Usuario: {user_id}")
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


def verificar_acceso_offline_by_user_id(user_id):
    """
    Verifica acceso en blockchain usando el ID numérico del usuario.
    
    Args:
        user_id: ID numérico del usuario (uint256) que viene del ESP
    
    Returns:
        (bool, usuario_data): True si existe y acceso autorizado, False si no existe
    """
    try:
        print("\n🔍 Verificando acceso en blockchain...")
        print(f"Buscando usuario con ID: {user_id}")

        # Verificar si el usuario existe directamente con el ID numérico
        existe = contract.functions.usuarioExiste(user_id).call()

        if not existe:
            print("🔒 ACCESO DENEGADO - No se encontró el usuario en blockchain.")
            return False, None

        # Si existe, obtener información del usuario
        usuario = contract.functions.obtenerUsuario(user_id).call()

        # usuario = (uint256 id, bytes32 idFingerprint, string nombre, string area, string puesto, uint256 fechaRegistro)
        user_id_ret = usuario[0]
        id_fingerprint = usuario[1]
        nombre = usuario[2]
        area = usuario[3]
        puesto = usuario[4]
        fecha_registro = usuario[5]

        print("\n" + "="*60)
        print("✅ ACCESO AUTORIZADO - Usuario encontrado en blockchain")
        print("="*60)
        print(f"ID Usuario: {user_id_ret}")
        print(f"Nombre: {nombre}")
        print(f"Área: {area}")
        print(f"Puesto: {puesto}")
        print(f"ID Fingerprint (bytes32): {id_fingerprint.hex()}")
        fecha_obj = datetime.fromtimestamp(fecha_registro)
        print(f"Fecha de registro: {fecha_obj.strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*60)

        return True, usuario

    except Exception as e:
        print(f"\n❌ Error en verificación: {e}")
        return False, None


def eliminar_usuario(user_id):
    """
    Elimina un usuario del blockchain usando su ID numérico.
    
    Args:
        user_id: ID numérico del usuario (uint256)
    """
    try:
        print(f"\n⏳ Eliminando usuario con ID {user_id} en blockchain...")
        nonce = w3.eth.get_transaction_count(caller)

        # Pasar directamente el ID numérico (uint256), sin convertir a bytes32
        txn = contract.functions.eliminarUsuario(user_id).build_transaction({
            'chainId': w3.eth.chain_id,
            'gas': 300000,
            'gasPrice': w3.eth.gas_price,
            'nonce': nonce,
        })

        signed_txn = w3.eth.account.sign_transaction(txn, private_key)
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        print(f"📤 Transacción enviada: {tx_hash.hex()}")
        print("⏳ Esperando confirmación...")
        
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

        if receipt.status == 1:
            print("✅ Usuario eliminado en blockchain.")
            return True
        else:
            print("❌ La transacción falló en la red blockchain.")
            return False
            
    except Exception as e:
        print(f"❌ No fue posible eliminar en blockchain: {e}")
        return False


def consultar_usuario(user_id):
    """
    Consulta información de un usuario por su ID numérico.
    Maneja errores de forma amigable.
    
    Args:
        user_id: ID numérico del usuario (uint256)
    """
    try:
        print(f"\n⏳ Consultando usuario ID {user_id}...")
        
        # Llamar directamente con el ID numérico (uint256)
        usuario = contract.functions.obtenerUsuario(user_id).call()

        # El contrato devuelve: (uint256 id, bytes32 idFingerprint, string nombre, string area, string puesto, uint256 fechaRegistro)
        user_id_ret = usuario[0]
        id_fingerprint_bytes32 = usuario[1]
        nombre = usuario[2]
        area = usuario[3]
        puesto = usuario[4]
        fecha_registro = datetime.fromtimestamp(usuario[5])

        print("\n" + "="*80)
        print("INFORMACIÓN DEL USUARIO")
        print("="*80)
        print(f"ID Usuario: {user_id_ret}")
        print(f"Nombre: {nombre}")
        print(f"Área: {area}")
        print(f"Puesto: {puesto}")
        print(f"ID Fingerprint (bytes32): {id_fingerprint_bytes32.hex()}")
        print(f"Fecha de registro: {fecha_registro.strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*80)

        return usuario
        
    except Exception as e:
        error_msg = str(e)
        
        # Detectar si el usuario no existe
        if "Usuario no existe" in error_msg or "execution reverted" in error_msg:
            print(f"\n❌ No existe un usuario con la ID {user_id}")
        else:
            print(f"\n❌ Error al consultar usuario: {e}")
        
        return None

def listar_usuarios():
    """
    Listar todos los usuarios activos desde el array de fingerprints del contrato.
    Evita intentar acceder a IDs eliminados.
    """
    try:
        # Obtener la lista de todos los fingerprints activos del contrato
        fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
        
        if not fingerprintsList or len(fingerprintsList) == 0:
            print("No hay usuarios registrados.")
            return
        
        total = len(fingerprintsList)
        print(f"\n{'='*80}")
        print(f"Usuarios registrados: {total}")
        print(f"{'='*80}")
        
        for i, fingerprint in enumerate(fingerprintsList, 1):
            try:
                # Obtener usuario directamente por su fingerprint
                usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                
                # usuario = (uint256 id, bytes32 idFingerprint, string nombre, string area, string puesto, uint256 fechaRegistro)
                user_id = usuario[0]
                nombre = usuario[2]
                area = usuario[3]
                puesto = usuario[4]
                fechaRegistro = usuario[5]
                
                fecha = datetime.fromtimestamp(fechaRegistro).strftime('%Y-%m-%d %H:%M')
                fingerprint_hex = fingerprint.hex()
                
                print(f"[{i}] ID: {user_id} | Nombre: {nombre} | Área: {area} | Puesto: {puesto}")
                print(f"    Fecha: {fecha} | Fingerprint: {fingerprint_hex}")
                print()
                
            except Exception as e:
                print(f"[{i}] Error al obtener usuario con fingerprint {fingerprint.hex()}: {e}")
                print()
    
    except Exception as e:
        print(f"Error al listar usuarios: {e}")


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
        if registrar_usuario(nombre, area, puesto, fingerprint_id_str, chosen_id):
            print("✅ Enrolamiento y registro completados correctamente.")
            return True
    print("❌ Enrolamiento falló.")
    return False

def verify_workflow():
    """
    Pide al ESP que verifique huella; ESP devuelve id si encontró; luego verificamos en blockchain.
    Si coincide, publicamos a un tercer tópico mensaje de apertura.
    """
    third_topic = "/resultado/cerradura"
    print("\nIniciando verificación de huella (pedir al ESP)...")
    mqtt_publish_command({"cmd":"verify"})

    ev = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
    if ev is None:
        print("⏱️ Timeout: no se recibió respuesta de verificación del ESP")
        return False

    status = ev.get("status")
    user_id = ev.get("id", None)  # El ESP devuelve el ID numérico
    print("Respuesta ESP:", ev)

    if status == "found" and user_id is not None:
        # Segunda verificación en blockchain usando el ID numérico
        ok, usuario = verificar_acceso_offline_by_user_id(user_id)
        
        if ok:
            print("\n✅ VERIFICACIÓN EXITOSA: abriendo candado")
            client.publish(third_topic, "Verificacion exitosa, candado abierto")
            
            # Pedir al usuario que vuelva a colocar su huella para cerrar
            print("\nAhora espere a que la misma persona coloque su huella para cerrar el candado.")
            mqtt_publish_command({"cmd":"verify_once_for_close"})
            
            ev2 = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
            if ev2 and ev2.get("status") == "found" and ev2.get("id") == user_id:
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

def delete_workflow(user_id):
    """
    Flujo completo de eliminación de usuario:
    1. Solicita al ESP que elimine la huella con el ID user_id
    2. Elimina el usuario del blockchain
    
    Args:
        user_id: ID numérico del usuario (1-100, etc.)
    """
    print(f"\nSolicitando borrado de huella ID {user_id} en ESP...")
    mqtt_publish_command({"cmd": "delete", "id": user_id})
    
    ev = wait_for_event(expected_event="delete_result", timeout=ESP_TIMEOUT)
    
    if ev and ev.get("status") == "success":
        print(f"✅ ESP confirmó eliminación de huella ID {user_id}")
        # Eliminar de blockchain usando el ID numérico directamente
        eliminar_usuario(user_id)
    else:
        print(f"❌ Error al eliminar en ESP o no hubo confirmación.")
        print(f"Respuesta del ESP: {ev}")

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
                chosen_id = int(input("Elija un ID de huella para el enrolamiento (1-127): ").strip())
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
