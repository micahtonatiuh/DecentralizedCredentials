import json
import time
import threading
import requests
from datetime import datetime

import paho.mqtt.client as mqtt
from web3 import Web3

# ==================== CONFIGURACIÓN DE CONEXION====================

# ---------- Configuración Blockchain -----------
w3 = Web3(Web3.HTTPProvider('https://sepolia.infura.io/v3/--your-infura-project-id-')) # REEMPLAZA con tu URL de nodo Ethereum
info = json.load(open('AccessControl3.json'))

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

# ---------- Funciones de Apoyo (ID Recomendado, Transacciones y Calcular costos) -----------
def obtener_id_recomendado(min_id=1, max_id=127):
    """
    Encuentra el ID más pequeño disponible (no registrado) en el rango especificado.
    
    Args:
        min_id: ID mínimo a considerar (default 1)
        max_id: ID máximo a considerar (default 127)
    
    Returns:
        int: ID disponible más pequeño, o None si todos están en uso
    """
    try:
        for id_candidato in range(min_id, max_id + 1):
            existe = contract.functions.usuarioExiste(id_candidato).call()
            if not existe:
                return id_candidato
        # Si llegamos aquí, todos los IDs están en uso
        return None
    except Exception as e:
        print(f"Error al buscar ID disponible: {e}")
        return None

def ejecutar_transaccion(funcion_contrato, gas_limit=300000, descripcion="Transacción"):
    """
    Función centralizada para ejecutar cualquier transacción en el contrato.
    Maneja nonce, gas, firma y envío automáticamente.
    
    Args:
        funcion_contrato: Función del contrato a ejecutar (ej: contract.functions.eliminarUsuario(user_id))
        gas_limit: Límite de gas para la transacción (default: 300000)
        descripcion: Descripción de la transacción para logs (default: "Transacción")
    
    Returns:
        (bool, dict): (True/False, receipt o None)
    """
    try:
        print(f"\n⏳ {descripcion}...")
        
        # Obtener nonce del remitente
        nonce = w3.eth.get_transaction_count(caller)
        
        # Construir transacción
        txn = funcion_contrato.build_transaction({
            'chainId': w3.eth.chain_id,
            'gas': gas_limit,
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
            print(f"✅ {descripcion} completada exitosamente")
            print(f"Bloque: {receipt.blockNumber} | Gas usado: {receipt.gasUsed}")
            
            # Mostrar costo de la transacción
            calcular_costo_transaccion(tx_hash)
            return True, receipt
        else:
            print(f"❌ {descripcion} falló en la red blockchain.")
            return False, None
            
    except Exception as e:
        print(f"❌ Error en {descripcion}: {e}")
        return False, None

def calcular_costo_transaccion(tx_hash):
    # Obtener receipt de la transacción
    receipt = w3.eth.get_transaction_receipt(tx_hash)
    tx = w3.eth.get_transaction(tx_hash)

    gas_used = receipt['gasUsed']
    gas_price = tx['gasPrice']  # en wei

    costo_wei = float(gas_used) * float(gas_price)
    costo_eth = Web3.from_wei(costo_wei, 'ether')
    print(f" ⬨ Costo de la transacción en ETH: {costo_eth:.18f} ETH")

    # Obtener precio actual de ETH en USD y MXN desde CoinGecko
    url = "https://api.coingecko.com/api/v3/simple/price?ids=ethereum&vs_currencies=usd,mxn"
    response = requests.get(url)
    data = response.json()
    eth_usd = data['ethereum']['usd']
    eth_mxn = data['ethereum']['mxn']

    costo_usd = float(costo_eth) * float(eth_usd)
    costo_mxn = float(costo_eth) * float(eth_mxn)

    print(f"Costo aproximado: {costo_usd:.10f} USD | {costo_mxn:.10f} MXN")
    return costo_eth, costo_usd, costo_mxn

def verificar_acceso_by_user_id(user_id):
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

# ---------- Funciones del contrato con costo (registrar y eliminar) -----------
def registrar_usuario(nombre, area, puesto, fingerprint_id_str, user_id):
    """
    Registra un nuevo usuario en la blockchain.
    
    Args:
        nombre: Nombre del usuario
        area: Área del usuario
        puesto: Puesto del usuario
        fingerprint_id_str: ID de la huella (se convertirá a bytes32)
        user_id: ID numérico único del usuario
    """
    try:
        # Convertir el ID de huella a hash (bytes32)
        idFingerprint = w3.keccak(text=fingerprint_id_str)

        # Construir la función del contrato
        funcion = contract.functions.registrarUsuario(
            user_id,            # uint256 _id
            idFingerprint,      # bytes32 _idFingerprint
            nombre,             # string _nombre
            area,               # string _area
            puesto              # string _puesto
        )

        # Ejecutar transacción usando la función centralizada
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=500000,
            descripcion=f"Registrando usuario {nombre} (ID: {user_id})"
        )

        if exito:
            print("\n" + "="*60)
            print("✅ USUARIO REGISTRADO EXITOSAMENTE EN BLOCKCHAIN")
            print("="*60)
            print(f"ID Usuario: {user_id}")
            print(f"Fingerprint ID (texto): {fingerprint_id_str}")
            print(f"Hash (idFingerprint bytes32): {idFingerprint.hex()}")
            print(f"Nombre: {nombre}")
            print(f"Área: {area}")
            print(f"Puesto: {puesto}")
            print(f"Fecha local: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print("="*60)
            return True
        else:
            print("\n❌ Error: No se pudo registrar el usuario en blockchain.")
            return False

    except Exception as e:
        print(f"\n❌ Error al registrar usuario: {e}")
        return False

def registrar_acceso_abierto_blockchain(user_id, nombre):
    """
    Registra en blockchain que el candado fue abierto.
    
    Args:
        user_id: ID del usuario
        nombre: Nombre del usuario
    """
    try:
        funcion = contract.functions.registrarAccesoAbierto(user_id)
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=200000,
            descripcion=f"Registrando apertura de candado para {nombre}"
        )
        return exito
    except Exception as e:
        print(f"❌ Error al registrar acceso abierto: {e}")
        return False

def registrar_acceso_cerrado_blockchain(user_id, nombre, timestamp_apertura, tiempo_abierto):
    """
    Registra en blockchain que el candado fue cerrado con toda la información.
    
    Args:
        user_id: ID del usuario
        nombre: Nombre del usuario
        timestamp_apertura: Timestamp de cuando se abrió
        tiempo_abierto: Tiempo que estuvo abierto en segundos
    """
    try:
        funcion = contract.functions.registrarAccesoCerrado(user_id, timestamp_apertura, tiempo_abierto)
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=250000,
            descripcion=f"Registrando cierre de candado para {nombre} (Abierto {tiempo_abierto}s)"
        )
        return exito
    except Exception as e:
        print(f"❌ Error al registrar acceso cerrado: {e}")
        return False

def eliminar_usuario(user_id):
    """
    Elimina un usuario del blockchain usando su ID numérico.
    
    Args:
        user_id: ID numérico del usuario (uint256)
    """
    try:
        # Construir la función del contrato
        funcion = contract.functions.eliminarUsuario(user_id)

        # Ejecutar transacción usando la función centralizada
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=300000,
            descripcion=f"Eliminando usuario con ID {user_id}"
        )

        return exito

    except Exception as e:
        print(f"❌ No fue posible eliminar en blockchain: {e}")
        return False

# ---------- Funciones del contrato sin costo (Consultar, Listar, Estadisticas) -----------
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

def obtener_historial_por_user_id(user_id):
    """
    Obtiene el historial completo de accesos para un usuario específico por su ID.
    
    Args:
        user_id: ID numérico del usuario
    
    Returns:
        list: Lista de eventos de acceso del usuario
    """
    try:
        # Verificar que el usuario existe
        if not contract.functions.usuarioExiste(user_id).call():
            print(f"\n❌ No existe un usuario con la ID {user_id}")
            return []
        
        # Obtener información del usuario
        usuario = contract.functions.obtenerUsuario(user_id).call()
        nombre = usuario[2]
        
        # Obtener total de eventos
        total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
        
        # Filtrar eventos del usuario
        eventos_usuario = []
        for i in range(total_eventos):
            evento = contract.functions.obtenerEventoAcceso(i).call()
            if evento[0] == user_id:  # evento[0] es userId
                eventos_usuario.append({
                    'indice': i,
                    'user_id': evento[0],
                    'nombre': evento[1],
                    'timestamp_apertura': evento[2],
                    'timestamp_cierre': evento[3],
                    'tiempo_abierto': evento[4],
                    'acceso_denegado': evento[5]
                })
        
        # Mostrar resultados
        if not eventos_usuario:
            print(f"\n❌ No hay historial de acceso para el usuario {nombre} (ID: {user_id})")
            return []
        
        print("\n" + "="*120)
        print(f"HISTORIAL DE ACCESO - {nombre.upper()} (ID: {user_id})")
        print("="*120)
        print(f"{'#':<4} {'Apertura':<20} {'Cierre':<20} {'Tiempo Abierto':<20} {'Estado':<15}")
        print("-"*120)
        
        for i, evento in enumerate(eventos_usuario, 1):
            fecha_apertura = datetime.fromtimestamp(evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')
            fecha_cierre = datetime.fromtimestamp(evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')
            tiempo_abierto_str = f"{evento['tiempo_abierto']//60}m {evento['tiempo_abierto']%60}s"
            estado = "✅ Exitoso" if not evento['acceso_denegado'] else "❌ Denegado"
            
            print(f"{i:<4} {fecha_apertura:<20} {fecha_cierre:<20} {tiempo_abierto_str:<20} {estado:<15}")
        
        print("="*120)
        print(f"\nTotal de accesos: {len(eventos_usuario)}")
        
        # Calcular estadísticas
        tiempo_total = sum(e['tiempo_abierto'] for e in eventos_usuario)
        tiempo_promedio = tiempo_total // len(eventos_usuario) if eventos_usuario else 0
        
        print(f"Tiempo total acumulado: {tiempo_total//60}m {tiempo_total%60}s")
        print(f"Tiempo promedio por acceso: {tiempo_promedio//60}m {tiempo_promedio%60}s")
        print("="*120)
        
        return eventos_usuario
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial por ID: {e}")
        return []

def obtener_historial_por_nombre(nombre_busqueda):
    """
    Obtiene el historial completo de accesos para un usuario específico por su nombre.
    Permite búsqueda parcial (insensible a mayúsculas/minúsculas).
    
    Args:
        nombre_busqueda: Nombre o parte del nombre del usuario
    
    Returns:
        list: Lista de eventos de acceso del usuario
    """
    try:
        nombre_busqueda = nombre_busqueda.strip().lower()
        
        if not nombre_busqueda:
            print("❌ Debe ingresar un nombre para buscar")
            return []
        
        # Buscar usuario por nombre
        fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
        usuario_encontrado = None
        user_id_encontrado = None
        
        for fingerprint in fingerprintsList:
            usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
            nombre_usuario = usuario[2].lower()
            
            if nombre_busqueda in nombre_usuario or nombre_usuario == nombre_busqueda:
                usuario_encontrado = usuario
                user_id_encontrado = usuario[0]
                break
        
        if not usuario_encontrado:
            print(f"\n❌ No se encontró usuario con el nombre '{nombre_busqueda}'")
            return []
        
        # Usar la función anterior para obtener el historial
        return obtener_historial_por_user_id(user_id_encontrado)
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial por nombre: {e}")
        return []

def obtener_historial_completo():
    """
    Obtiene el historial completo de TODOS los accesos de todos los usuarios.
    """
    try:
        # Obtener total de eventos
        total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
        
        if total_eventos == 0:
            print("\n❌ No hay historial de accesos registrado")
            return []
        
        # Obtener todos los eventos
        todos_eventos = []
        for i in range(total_eventos):
            evento = contract.functions.obtenerEventoAcceso(i).call()
            todos_eventos.append({
                'indice': i,
                'user_id': evento[0],
                'nombre': evento[1],
                'timestamp_apertura': evento[2],
                'timestamp_cierre': evento[3],
                'tiempo_abierto': evento[4],
                'acceso_denegado': evento[5]
            })
        
        # Mostrar resultados
        print("\n" + "="*130)
        print("HISTORIAL COMPLETO DE ACCESOS - TODOS LOS USUARIOS")
        print("="*130)
        print(f"{'#':<4} {'Usuario':<25} {'ID':<5} {'Apertura':<20} {'Cierre':<20} {'Tiempo Abierto':<20} {'Estado':<15}")
        print("-"*130)
        
        for i, evento in enumerate(todos_eventos, 1):
            nombre = evento['nombre'][:24]
            user_id = evento['user_id']
            fecha_apertura = datetime.fromtimestamp(evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')
            fecha_cierre = datetime.fromtimestamp(evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')
            tiempo_abierto_str = f"{evento['tiempo_abierto']//60}m {evento['tiempo_abierto']%60}s"
            estado = "✅ Exitoso" if not evento['acceso_denegado'] else "❌ Denegado"
            
            print(f"{i:<4} {nombre:<25} {user_id:<5} {fecha_apertura:<20} {fecha_cierre:<20} {tiempo_abierto_str:<20} {estado:<15}")
        
        print("="*130)
        print(f"\nTotal de accesos registrados: {len(todos_eventos)}")
        
        # Calcular estadísticas generales
        tiempo_total = sum(e['tiempo_abierto'] for e in todos_eventos)
        tiempo_promedio = tiempo_total // len(todos_eventos) if todos_eventos else 0
        accesos_exitosos = sum(1 for e in todos_eventos if not e['acceso_denegado'])
        accesos_denegados = sum(1 for e in todos_eventos if e['acceso_denegado'])
        
        print(f"Accesos exitosos: {accesos_exitosos}")
        print(f"Accesos denegados: {accesos_denegados}")
        print(f"Tiempo total acumulado: {tiempo_total//3600}h {(tiempo_total%3600)//60}m {tiempo_total%60}s")
        print(f"Tiempo promedio por acceso: {tiempo_promedio//60}m {tiempo_promedio%60}s")
        print("="*130)
        
        return todos_eventos
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial completo: {e}")
        return []

def obtener_estadisticas():
    try:
        total = contract.functions.obtenerTotalUsuarios().call()
        total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
        balance = w3.from_wei(w3.eth.get_balance(caller), 'ether')
        print("\n" + "="*60)
        print("ESTADÍSTICAS")
        print(f"Total usuarios: {total}")
        print(f"Total eventos de acceso: {total_eventos}")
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
    Flujo mejorado de verificación:
    1. Pide al usuario que ponga su dedo
    2. Si es exitoso, abre el candado y registra en blockchain
    3. Espera a que el mismo usuario cierre el candado
    4. Registra el cierre y tiempo total en blockchain
    """
    third_topic = "/resultado/cerradura"
    print("\n" + "="*80)
    print("MODO VERIFICACIÓN - ACCESO A CERRADURA")
    print("="*80)
    print("\n👆 Por favor, coloque su dedo en el lector de huella digital...")
    print("(Presione cualquier tecla para cancelar)\n")
    
    # Primera verificación - APERTURA
    mqtt_publish_command({"cmd": "verify"})
    
    reintentos_apertura = 0
    max_reintentos = 3
    verificacion_exitosa_apertura = False
    user_id_apertura = None
    usuario_apertura = None
    timestamp_apertura = None
    
    while reintentos_apertura < max_reintentos and not verificacion_exitosa_apertura:
        ev = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
        
        if ev is None:
            print("⏱️ Timeout: no se recibió respuesta de verificación del ESP")
            break
        
        status = ev.get("status")
        user_id = ev.get("id", None)
        
        if status == "found" and user_id is not None:
            # Verificar en blockchain
            ok, usuario = verificar_acceso_by_user_id(user_id)
            
            if ok:
                user_id_apertura = user_id
                usuario_apertura = usuario
                timestamp_apertura = int(time.time())
                verificacion_exitosa_apertura = True
                
                print("\n" + "="*80)
                print("✅ VERIFICACIÓN EXITOSA - CANDADO ABIERTO")
                print("="*80)
                print(f"Usuario: {usuario[2]} (ID: {user_id})")
                print(f"Hora de apertura: {datetime.fromtimestamp(timestamp_apertura).strftime('%Y-%m-%d %H:%M:%S')}")
                print("="*80)
                
                # Registrar en blockchain
                registrar_acceso_abierto_blockchain(user_id, usuario[2])
                
                # Publicar que se abrió
                client.publish(third_topic, json.dumps({
                    "evento": "candado_abierto",
                    "usuario_id": user_id,
                    "usuario_nombre": usuario[2],
                    "timestamp": timestamp_apertura
                }))
                
            else:
                print("🔒 Huella no registrada en blockchain.")
                reintentos_apertura += 1
                
                if reintentos_apertura < max_reintentos:
                    print(f"\nIntento {reintentos_apertura} de {max_reintentos}")
                    print("👆 Por favor, intente nuevamente...\n")
                    mqtt_publish_command({"cmd": "verify"})
        
        elif status == "notfound":
            print("🔒 Huella no reconocida por el ESP.")
            reintentos_apertura += 1
            
            if reintentos_apertura < max_reintentos:
                print(f"\nIntento {reintentos_apertura} de {max_reintentos}")
                print("👆 Por favor, intente nuevamente...\n")
                mqtt_publish_command({"cmd": "verify"})
        
        else:
            print(f"❓ Respuesta inesperada del ESP: {ev}")
            reintentos_apertura += 1
            
            if reintentos_apertura < max_reintentos:
                print(f"\nIntento {reintentos_apertura} de {max_reintentos}")
                print("👆 Por favor, intente nuevamente...\n")
                mqtt_publish_command({"cmd": "verify"})
    
    # Si la apertura falló, salir
    if not verificacion_exitosa_apertura:
        print("\n❌ No se pudo abrir el candado después de varios intentos.")
        return False
    
    # ===== SEGUNDA VERIFICACIÓN - CIERRE =====
    print("\n" + "="*80)
    print("ESPERANDO CIERRE - CANDADO ABIERTO")
    print("="*80)
    print("⏱️  El candado está abierto. El mismo usuario debe colocar su huella para cerrar.")
    print("(Presione cualquier tecla para cancelar)\n")
    
    mqtt_publish_command({"cmd": "verify_once_for_close"})
    
    verificacion_exitosa_cierre = False
    
    while not verificacion_exitosa_cierre:
        ev2 = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
        
        if ev2 is None:
            print("⏱️ Timeout: no se recibió respuesta de verificación del ESP")
            print("Reintentando...\n")
            mqtt_publish_command({"cmd": "verify_once_for_close"})
            continue
        
        status2 = ev2.get("status")
        user_id_cierre = ev2.get("id", None)
        
        if status2 == "found" and user_id_cierre is not None:
            # Verificar que sea el mismo usuario
            if user_id_cierre == user_id_apertura:
                # Misma persona - Cerrar
                timestamp_cierre = int(time.time())
                tiempo_abierto = timestamp_cierre - timestamp_apertura
                
                print("\n" + "="*80)
                print("✅ CANDADO CERRADO")
                print("="*80)
                print(f"Usuario: {usuario_apertura[2]} (ID: {user_id_apertura})")
                print(f"Hora de apertura: {datetime.fromtimestamp(timestamp_apertura).strftime('%Y-%m-%d %H:%M:%S')}")
                print(f"Hora de cierre: {datetime.fromtimestamp(timestamp_cierre).strftime('%Y-%m-%d %H:%M:%S')}")
                print(f"Tiempo total abierto: {tiempo_abierto} segundos ({tiempo_abierto//60}m {tiempo_abierto%60}s)")
                print("="*80)
                
                # Registrar en blockchain
                registrar_acceso_cerrado_blockchain(user_id_apertura, usuario_apertura[2], timestamp_apertura, tiempo_abierto)
                
                # Publicar que se cerró
                client.publish(third_topic, json.dumps({
                    "evento": "candado_cerrado",
                    "usuario_id": user_id_apertura,
                    "usuario_nombre": usuario_apertura[2],
                    "timestamp_apertura": timestamp_apertura,
                    "timestamp_cierre": timestamp_cierre,
                    "tiempo_abierto": tiempo_abierto
                }))
                
                verificacion_exitosa_cierre = True
                return True
            
            else:
                # Diferente usuario
                print("❌ Verificación fallida: usuario diferente")
                print(f"Se esperaba ID {user_id_apertura}, pero se detectó ID {user_id_cierre}")
                print("Intente nuevamente con la misma persona...\n")
                mqtt_publish_command({"cmd": "verify_once_for_close"})
        
        elif status2 == "notfound":
            print("❌ Verificación fallida, vuelve a intentarlo")
            print("Esperando nueva verificación...\n")
            mqtt_publish_command({"cmd": "verify_once_for_close"})
        
        else:
            print(f"❓ Respuesta inesperada: {ev2}")
            print("Reintentando...\n")
            mqtt_publish_command({"cmd": "verify_once_for_close"})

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
        print("🔒 SISTEMA DE CERRADURA ELECTRÓNICA (HUELLA + BLOCKCHAIN)")
        print("="*60)
        print("1. Registrar nuevo usuario (enrolar huella)")
        print("2. Verificar acceso por huella (abrir/cerrar candado)")
        print("3. Eliminar huella (ESP + blockchain)")
        print("4. Consultar usuario por ID (blockchain)")
        print("5. Listar usuarios (blockchain)")
        print("6. Obtener historial de accesos por ID")
        print("7. Obtener historial de accesos por nombre")
        print("8. Obtener historial completo de accesos")
        print("9. Obtener estadísticas")
        print("10. Salir")
        print("="*60)
        opt = input("Seleccione una opción: ").strip()

        # === OPCIÓN 1: REGISTRAR USUARIO ===
        if opt == "1":
            print("\n📝 REGISTRO DE NUEVO USUARIO")
            nombre = input("Nombre completo: ").strip()
            area = input("Área: ").strip()
            puesto = input("Puesto: ").strip()

            if not all([nombre, area, puesto]):
                print("❌ Todos los campos son obligatorios.")
                input("\nPresione ENTER para continuar...")
                continue

            # Obtener ID recomendado
            id_recomendado = obtener_id_recomendado()
            if id_recomendado is None:
                print("❌ No hay IDs disponibles (rango 1-127 lleno).")
                input("\nPresione ENTER para continuar...")
                continue

            print(f"\n🔹 ID recomendado para huella: {id_recomendado}")
            chosen_id = None

            # Bucle para reintentos del ID
            while True:
                prompt = f"Ingrese un ID entre 1 y 127 (ENTER = {id_recomendado}, o 'cancelar' para volver): "
                entry = input(prompt).strip()

                if entry.lower() == "cancelar":
                    print("↩️ Registro cancelado por el usuario.")
                    break

                if entry.lower() == "no quiero":
                    print("Si quieres Puto, pon un ID.")
                    continue

                if entry == "":
                    entry = str(id_recomendado)

                try:
                    chosen_id = int(entry)
                    if chosen_id < 1 or chosen_id > 127:
                        print("⚠️ ID fuera de rango (1–127). Intente nuevamente.")
                        continue

                    # Verificar existencia del ID en blockchain
                    try:
                        existe = contract.functions.usuarioExiste(chosen_id).call()
                    except Exception as e:
                        print(f"⚠️ No se pudo verificar el ID en blockchain: {e}")
                        continue

                    if existe:
                        print(f"⚠️ El ID {chosen_id} ya está registrado. Intente con otro.")
                        continue

                    # Si todo va bien, se procede al enrolamiento
                    enroll_workflow(nombre, area, puesto, chosen_id)
                    break

                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 2: VERIFICAR USUARIO ===
        elif opt == "2":
            verify_workflow()
        # === OPCIÓN 3: ELIMINAR USUARIO ===
        elif opt == "3":
            print("\n🗑️  ELIMINAR USUARIO / HUELLA")
            while True:
                fid = input("Ingrese ID de huella a eliminar (1–127, o 'cancelar' para volver): ").strip()
                if fid.lower() == "cancelar":
                    print("↩️ Eliminación cancelada por el usuario.")
                    break

                try:
                    fid = int(fid)
                    if fid < 1 or fid > 127:
                        print("⚠️ ID fuera de rango (1–127). Intente nuevamente.")
                        continue

                    # Verificar si existe antes de eliminar
                    try:
                        existe = contract.functions.usuarioExiste(fid).call()
                    except Exception as e:
                        print(f"⚠️ Error al verificar existencia en blockchain: {e}")
                        continue

                    if not existe:
                        print(f"⚠️ El usuario con ID {fid} no existe en blockchain.")
                        continuar = input("¿Desea intentar con otro ID? (s/n): ").strip().lower()
                        if continuar == "s":
                            continue
                        else:
                            break
                    
                    # Confirmación de eliminación
                    confirmar = input(f"¿Seguro que desea eliminar el usuario con ID {fid}? (s/n): ").strip().lower()
                    if confirmar != "s":
                        print("↩️ Operación cancelada.")
                        break

                    # Ejecutar eliminación
                    delete_workflow(fid)
                    break

                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 4: CONSULTAR USUARIO ===
        elif opt == "4":
            print("\n🔍 CONSULTAR USUARIO EN BLOCKCHAIN")
            while True:
                uid = input("Ingrese ID de usuario a consultar (1-127, o 'cancelar' para volver): ").strip()
                
                if uid.lower() == "cancelar":
                    print("↩️ Consulta cancelada por el usuario.")
                    break
                
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127). Intente nuevamente.")
                        continue

                    # Consultar usuario
                    print("\nConsultando usuario con ID {uid} en blockchain...")
                    try:
                        consultar_usuario(uid)
                        break
                    except ValueError:
                        print(f"⚠️ Error al consultar usuario: {e}")
                        continuar = input("¿Desea intentar con otro ID? (s/n): ").strip().lower()
                        if continuar == "s":
                            continue
                        else:
                            break

                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 5: LISTAR USUARIOS ===
        elif opt == "5":
            listar_usuarios()
        # === OPCIÓN 6: HISTORIAL POR ID (solo usuarios existentes) ===
        elif opt == "6":
            print("\n🔍 OBTENER HISTORIAL DE ACCESOS POR ID")
            while True:
                uid = input("Ingrese ID de usuario a consultar (1-127, o 'cancelar' para volver): ").strip()
                if uid.lower() == "cancelar":
                        print("↩️ Consulta cancelada por el usuario.")
                        break
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127).")
                        continue

                    if uid == "":
                        print("❌ Debe ingresar un ID")
                        print("Intente nuevamente.\n")
                        continue

                    # Verificar existencia del ID en blockchain
                    try:
                        existe = contract.functions.usuarioExiste(uid).call()
                    except Exception as e:
                        print(f"⚠️ No se pudo verificar el ID en blockchain: {e}")
                        continue
                    
                    if not existe:
                        print(f"\n❌ No existe un usuario con la ID {uid}")
                        print("Intente nuevamente.\n")
                        continue

                    obtener_historial_por_user_id(uid)
                    break

                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                except Exception as e:
                    print(f"❌ Error: {e}")
                    print("Intente nuevamente.\n")
        # === OPCIÓN 7: HISTORIAL POR NOMBRE (solo usuarios existentes) ===
        elif opt == "7":
            print("\n🔍 OBTENER HISTORIAL DE ACCESOS POR NOMBRE")
            historial_encontrado = False
            
            while not historial_encontrado:
                nombre = input("Ingrese el nombre (o parte del nombre) del usuario (o 'cancelar' para volver): ").strip()
                
                # Opción para cancelar
                if nombre.lower() == "cancelar":
                    print("↩️ Consulta cancelada por el usuario.")
                    historial_encontrado = True
                    continue
                
                # Validar que no esté vacío
                if nombre == "":
                    print("❌ Debe ingresar un nombre")
                    print("Intente nuevamente.\n")
                    continue
                
                # Validar que no sea un número
                if nombre.isdigit():
                    print("❌ Por favor ingrese un nombre de usuario, no un número")
                    print("(Si desea buscar por ID, use la opción 6)")
                    print("Intente nuevamente.\n")
                    continue
                
                # Validar que no contenga caracteres especiales peligrosos
                caracteres_validos = set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ñÑáéíóúÁÉÍÓÚ')
                if not all(c in caracteres_validos for c in nombre):
                    print("❌ El nombre contiene caracteres no válidos")
                    print("Use solo letras, números y espacios")
                    print("Intente nuevamente.\n")
                    continue
                
                # Intentar obtener el historial
                try:
                    eventos = obtener_historial_por_nombre(nombre)
                    
                    # Si no encontró resultados, permitir reintentar
                    if not eventos:
                        reintentar = input("\n¿Desea intentar con otro nombre? (s/n): ").strip().lower()
                        if reintentar != "s":
                            historial_encontrado = True
                        print()
                    else:
                        # Historial encontrado exitosamente
                        historial_encontrado = True
                
                except Exception as e:
                    print(f"❌ Error al buscar historial: {e}")
                    reintentar = input("¿Desea intentar de nuevo? (s/n): ").strip().lower()
                    if reintentar != "s":
                        historial_encontrado = True
                    print()
        # === OPCIÓN 8: HISTORIAL COMPLETO===
        elif opt == "8":
            obtener_historial_completo()  
        # === OPCIÓN 9: ESTADISTICAS GENERALES===
        elif opt == "9":
            obtener_estadisticas()
        # === OPCIÓN 10: SALIR ===
        elif opt == "10":
            print("Saliendo...")
            break
        else:
            print("❌ Opción inválida.")

        time.sleep(1)
        continue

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
    time.sleep(2)
    # Iniciar menú
    menu()
    client.loop_stop()
    client.disconnect()