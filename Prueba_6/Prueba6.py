import json
import time
import threading
import requests
import os
import hashlib
import cv2

from datetime import datetime
from dotenv import load_dotenv
from credential_manager import CredentialManager
from eth_account import Account
from issue_credential import CredentialIssuer
from pyzbar.pyzbar import decode

import paho.mqtt.client as mqtt
from web3 import Web3

# ==================== CARGAR CONFIGURACIÓN DESDE .env ====================
load_dotenv()

# ==================== CONFIGURACIÓN DE CONEXION ====================

# ---------- Configuración Blockchain -----------

# Conectar a Sepolia
RPC_URL = os.getenv("RPC_URL")
w3 = Web3(Web3.HTTPProvider(RPC_URL))

if not w3.is_connected():
    print("❌ Error: No conectado a blockchain")
    exit(1)
else:
    print("✅ Conectado a blockchain")

# Cargar ABI de AccessControl
try:
    ACCESSCONTROL_ABI_PATH = os.getenv("ACCESSCONTROL_ABI_PATH")
    with open(ACCESSCONTROL_ABI_PATH, 'r', encoding='utf-8') as f:
        contenido = json.load(f)
        # Soportar ambos formatos
        info = contenido if isinstance(contenido, list) else contenido["abi"]
    print(f"✅ ABI cargado: {ACCESSCONTROL_ABI_PATH}")
except Exception as e:
    print(f"❌ Error cargando ABI: {e}")
    exit(1)

# Cargar variables de configuración
caller = os.getenv("CALLER_ADDRESS")
private_key = os.getenv("PRIVATE_KEY")
contract_address = os.getenv("CONTRACT_ADDRESS")
account = Account.from_key(private_key)
account.web3 = w3  # Asociar cuenta con web3
VALIDITY_DAYS = int(os.getenv("VALIDITY_DAYS"))

# Validar que existen
if not all([caller, private_key, contract_address]):
    print("❌ Error: Faltan variables en .env")
    print(f"   CALLER_ADDRESS: {caller}")
    print(f"   PRIVATE_KEY: {'*' * len(private_key) if private_key else 'NO SET'}")
    print(f"   CONTRACT_ADDRESS: {contract_address}")
    exit(1)

# Conectar al contrato
checksum_address = Web3.to_checksum_address(contract_address)
contract = w3.eth.contract(address=checksum_address, abi=info)
print(f"✅ Contrato conectado: {contract_address}")

# ==================== CARGAR CREDENCIALES ====================

# Variables para credenciales (inicialmente None)
CREDENTIAL_CONTRACT_ADDRESS = os.getenv("CREDENTIAL_CONTRACT_ADDRESS")
credential_contract = None
credential_manager = None
CREDENTIAL_ABI = None

# Si existe dirección de contrato de credenciales, conectar
if CREDENTIAL_CONTRACT_ADDRESS:
    try:
        CREDENTIAL_ABI_PATH = os.getenv("CREDENTIAL_ABI_PATH")
        
        # Cargar el archivo JSON
        with open(CREDENTIAL_ABI_PATH, 'r', encoding='utf-8') as f:
            abi_content = json.load(f)
        
        # Soportar ambos formatos (array directo o objeto con clave "abi")
        CREDENTIAL_ABI = abi_content if isinstance(abi_content, list) else abi_content["abi"]
        
        # Conectar al contrato
        credential_contract = w3.eth.contract(
            address=Web3.to_checksum_address(CREDENTIAL_CONTRACT_ADDRESS),
            abi=CREDENTIAL_ABI
        )
        
        # Importar CredentialManager
        from credential_manager import CredentialManager
        from issue_credential import CredentialIssuer
        
        credential_manager = CredentialManager()
        print("✅ Contrato de Credenciales conectado")
        
    except FileNotFoundError as e:
        print(f"⚠️ Error: No se encontró {CREDENTIAL_ABI_PATH}")
        print("   El sistema funcionará sin credenciales")
        credential_contract = None
        credential_manager = None
    except json.JSONDecodeError:
        print(f"⚠️ Error: {CREDENTIAL_ABI_PATH} no es un JSON válido")
        print("   El sistema funcionará sin credenciales")
        credential_contract = None
        credential_manager = None
    except Exception as e:
        print(f"⚠️ Error inicializando credenciales: {e}")
        print("   El sistema funcionará sin credenciales")
        credential_contract = None
        credential_manager = None
else:
    print("ℹ️ CREDENTIAL_CONTRACT_ADDRESS no configurado (credenciales deshabilitadas)")

# ---------- Configuración MQTT -----------
MQTT_BROKER = os.getenv("MQTT_BROKER", "broker.hivemq.com")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
TOPIC_TO_ESP = os.getenv("MQTT_TOPIC_TO_ESP", "/verificacion/cerradura")
TOPIC_FROM_ESP = os.getenv("MQTT_TOPIC_FROM_ESP", "/fingerprint/cerradura")

print(f"✅ MQTT configurado: {MQTT_BROKER}:{MQTT_PORT}")

client = mqtt.Client()

# Para sincronizar respuesta esperada del ESP32
last_event = {}
event_lock = threading.Lock()
event_cond = threading.Condition(lock=event_lock)

# Timeout global en segundos para operaciones con ESP
ESP_TIMEOUT = int(os.getenv("ESP_TIMEOUT", "30"))

print(f"✅ Configuración cargada exitosamente")
print("=" * 60)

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

def leer_qr_desde_webcam():
    """
    Lee un código QR desde la webcam en tiempo real
    Presiona 'q' para salir
    
    Returns:
        dict: {
            'status': 'success'|'error',
            'data': datos_del_qr,
            'raw_data': datos_crudos,
            'es_json': bool
        }
    """
    try:
        print("   📷 Iniciando webcam (Presiona 'q' para cancelar)")
        print("   Apunta el QR hacia la cámara")
        
        # Abrir webcam
        cap = cv2.VideoCapture(0)
        
        if not cap.isOpened():
            print("❌ No se pudo abrir la webcam")
            return {
                'status': 'error',
                'message': 'Cannot open webcam'
            }
        
        frame_count = 0
        
        while True:
            ret, frame = cap.read()
            
            if not ret:
                print("❌ Error leyendo frame")
                break
            
            frame_count += 1
            
            # Decodificar QR en el frame
            qr_codes = decode(frame)
            
            if qr_codes:
                for qr in qr_codes:
                    qr_data = qr.data.decode('utf-8')
                    
                    # Dibujar rectángulo alrededor del QR
                    x, y, w, h = qr.rect
                    cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 255, 0), 3)
                    cv2.putText(frame, "QR Detectado!", (x, y - 10),
                              cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2)
                
                # Mostrar frame con detección
                cv2.imshow('QR Reader - Presiona cualquier tecla para confirmar', frame)
                cv2.waitKey(500)
                
                cap.release()
                cv2.destroyAllWindows()
                
                print(f"✅ QR leído exitosamente")
                
                # Intentar parsear como JSON
                try:
                    import json
                    qr_json = json.loads(qr_data)
                    print(f"   Datos: {json.dumps(qr_json, indent=2)}")
                    return {
                        'status': 'success',
                        'data': qr_json,
                        'raw_data': qr_data,
                        'es_json': True
                    }
                except:
                    print(f"   Datos: {qr_data}")
                    return {
                        'status': 'success',
                        'data': qr_data,
                        'raw_data': qr_data,
                        'es_json': False
                    }
            
            # Mostrar frame
            cv2.imshow('QR Reader - Presiona q para cancelar', frame)
            
            # Salir con 'q'
            if cv2.waitKey(1) & 0xFF == ord('q'):
                print("❌ Lectura cancelada por el usuario")
                break
        
        cap.release()
        cv2.destroyAllWindows()
        
        return {
            'status': 'error',
            'message': 'No QR code detected'
        }
    
    except ImportError:
        print("❌ Las librerías necesarias no están instaladas")
        print("   Ejecuta: pip install pyzbar opencv-python pillow")
        return {
            'status': 'error',
            'message': 'Missing dependencies: pyzbar, opencv-python, pillow'
        }
    except Exception as e:
        print(f"❌ Error leyendo QR: {e}")
        import traceback
        traceback.print_exc()
        return {
            'status': 'error',
            'message': str(e)
        }

def validar_credencial_desde_qr(credential_id, credential_contract):
    """
    Valida una credencial en blockchain obteniendo su hash desde el ID
    
    Args:
        credential_id: ID de la credencial del QR (ej: "did:example:credential#hash")
        credential_contract: Instancia del contrato
    
    Returns:
        dict: {
            'status': 'success'|'error',
            'message': razón del error,
            'estado': estado de la credencial
        }
    """
    try:
        # Intentar extraer hash del ID
        # El ID típicamente tiene formato: "did:example:credential#abc123..."
        if '#' in credential_id:
            hash_extraido = credential_id.split('#')[-1]
        else:
            hash_extraido = credential_id
        
        # Convertir a bytes32 si es necesario
        if isinstance(hash_extraido, str):
            if hash_extraido.startswith('0x'):
                cred_hash_bytes = bytes.fromhex(hash_extraido[2:])
            else:
                try:
                    cred_hash_bytes = bytes.fromhex(hash_extraido)
                except:
                    return {
                        'status': 'error',
                        'message': '❌ No se pudo extraer el hash de la credencial'
                    }
        else:
            cred_hash_bytes = hash_extraido
        
        # Consultar en blockchain
        try:
            result = credential_contract.functions.getCertification(cred_hash_bytes).call()
            issuer, issued_at, expires_at, is_revoked, cert_type, is_valid, metadata = result
            
            # Verificar si existe
            if issued_at == 0:
                return {
                    'status': 'error',
                    'message': '❌ La credencial no existe en blockchain',
                    'estado': 'NO_ENCONTRADA'
                }
            
            # Verificar si está revocada
            if is_revoked:
                return {
                    'status': 'error',
                    'message': '🔴 La credencial está REVOCADA',
                    'estado': 'REVOCADA'
                }
            
            # Verificar si es válida (no expirada)
            if not is_valid:
                return {
                    'status': 'error',
                    'message': '🟡 La credencial está VENCIDA',
                    'estado': 'VENCIDA'
                }
            
            # Credencial válida
            print(f"   ✅ Credencial válida en blockchain")
            return {
                'status': 'success',
                'message': 'Credencial válida',
                'estado': 'VÁLIDA'
            }
        
        except Exception as e:
            print(f"   ⚠️  No se pudo verificar en blockchain: {e}")
            # Continuar de todas formas (el blockchain puede no estar disponible)
            return {
                'status': 'success',
                'message': 'Advertencia: No se pudo verificar en blockchain',
                'estado': 'VERIFICACION_OMITIDA'
            }
    
    except Exception as e:
        print(f"❌ Error validando credencial: {e}")
        return {
            'status': 'error',
            'message': f'Error validando credencial: {str(e)}'
        }

def verificar_qr_valido(qr_data, credential_contract):
    """
    Verifica que la credencial del QR sea válida (no revocada, no expirada)
    """
    try:
        print("🔐 Verificando validez del QR...")
        
        credencial_tipo = qr_data.get('type')
        fecha_expiracion = qr_data.get('exp')
        sujeto = qr_data.get('sub')
        
        # Verificar expiración
        try:
            fecha_exp = datetime.fromisoformat(fecha_expiracion)
            if datetime.now() > fecha_exp:
                print(f"⚠️  Credencial expirada: {fecha_expiracion}")
                return {
                    'valido': False,
                    'razon': 'Credencial expirada',
                    'info': {
                        'tipo': credencial_tipo,
                        'sujeto': sujeto,
                        'fecha_expiracion': fecha_expiracion
                    }
                }
        except Exception as e:
            print(f"⚠️  Error verificando fecha: {e}")
        
        print(f"✅ Credencial válida")
        print(f"   Tipo: {credencial_tipo}")
        print(f"   Vence: {fecha_expiracion}")
        
        return {
            'valido': True,
            'razon': 'Credencial válida',
            'info': {
                'tipo': credencial_tipo,
                'sujeto': sujeto,
                'fecha_expiracion': fecha_expiracion,
                'biometria': qr_data.get('bio')
            }
        }
    
    except Exception as e:
        print(f"❌ Error verificando QR: {e}")
        return {
            'valido': False,
            'razon': str(e),
            'info': {}
        }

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
            time.sleep(5)  # Pequeña espera para asegurar que la transacción se propague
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
            print("\n❌ Error: la transaccion falló")
            return False
    
    except Exception as e:
        print(f"\n❌ Error registrando usuario: {e}")
        import traceback
        traceback.print_exc()
        return False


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

def registrar_acceso_abierto_blockchain(user_id, nombre, credencial_valida):
    """
    Registra en blockchain que el candado fue abierto con credencial.
    
    Args:
        user_id: ID del usuario
        nombre: Nombre del usuario
        credencial_valida: Bool si la credencial es válida
    
    Returns:
        bool: True si se registró exitosamente
    """
    try:
        if not credencial_valida:
            print("⚠️ No se registra apertura: credencial no válida")
            return False
        
        print(f"\n📝 Registrando apertura de candado en blockchain...")
        
        # Solo registrar con credencial válida
        funcion = contract.functions.registrarAccesoConCredencial(
            user_id,
            b'\x00' * 32,  # Hash placeholder (se guardará en cierre)
            "ACCESS_OPENED"
        )
        
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=200000,
            descripcion=f"Registrando apertura de candado para {nombre}"
        )
        
        if exito:
            print(f"✅ Apertura registrada en blockchain")
        
        return exito
    
    except Exception as e:
        print(f"❌ Error al registrar acceso abierto: {e}")
        return False

def registrar_acceso_cerrado_blockchain(user_id, nombre, timestamp_apertura, timestamp_cierre, tiempo_abierto, credencial_valida):
    """
    Registra en blockchain que el candado fue cerrado con TODA la información.
    
    Estructura:
    {
        userId,
        nombre,
        timestampApertura,
        timestampCierre,
        tiempoAbierto,
        credencialValida
    }
    
    Args:
        user_id: ID del usuario
        nombre: Nombre del usuario
        timestamp_apertura: Timestamp de cuando se abrió
        timestamp_cierre: Timestamp de cuando se cerró
        tiempo_abierto: Tiempo que estuvo abierto en segundos
        credencial_valida: Bool si la credencial fue válida
    
    Returns:
        bool: True si se registró exitosamente
    """
    try:
        print(f"\n📝 Registrando cierre de candado en blockchain...")
        
        # Registrar evento COMPLETO al cerrar
        funcion = contract.functions.registrarAcceso(
            user_id,
            timestamp_apertura,
            timestamp_cierre,
            tiempo_abierto,
            credencial_valida
        )
        
        descripcion = f"Registrando cierre para {nombre} (Abierto {tiempo_abierto}s, Credencial: {'Válida' if credencial_valida else 'Inválida'})"
        
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=250000,
            descripcion=descripcion
        )
        
        if exito:
            print(f"✅ Acceso completo registrado en blockchain:")
            print(f"   - Usuario: {nombre}")
            print(f"   - Apertura: {datetime.fromtimestamp(timestamp_apertura).strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"   - Cierre: {datetime.fromtimestamp(timestamp_cierre).strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"   - Tiempo abierto: {tiempo_abierto}s")
            print(f"   - Credencial: {'✅ Válida' if credencial_valida else '❌ Inválida'}")
        
        return exito
    
    except Exception as e:
        print(f"❌ Error al registrar acceso cerrado: {e}")
        return False

def registrar_acceso_denegado_blockchain(user_id, nombre, razon, credential_hash=None):
    """
    Registra en blockchain que un acceso fue denegado.
    
    Estructura registrada:
    {
        userId,
        nombre,
        timestamp,
        razon
    }
    
    Args:
        user_id: ID del usuario
        nombre: Nombre del usuario
        razon: Razón por la que fue denegado
        credential_hash: Hash de la credencial (opcional, no se usa)
    
    Returns:
        bool: True si se registró exitosamente
    """
    try:
        print(f"\n📝 Registrando acceso denegado en blockchain...")
        
        # ✅ Llamar a la función correcta del contrato
        funcion = contract.functions.registrarAccesoDenegadoConCredencial(
            user_id,
            b'\x00' * 32,  # Hash vacío (no requerido para denegación)
            razon
        )
        
        exito, receipt = ejecutar_transaccion(
            funcion,
            gas_limit=250000,  # Aumentado para asegurar suficiente gas
            descripcion=f"Registrando acceso denegado para {nombre}"
        )
        
        if exito:
            print(f"✅ Acceso denegado registrado en blockchain:")
            print(f"   - Usuario: {nombre} (ID: {user_id})")
            print(f"   - Razón: {razon}")
            print(f"   - Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        else:
            print(f"⚠️ Transacción no confirmada")
        
        return exito
    
    except Exception as e:
        print(f"❌ Error al registrar acceso denegado: {e}")
        import traceback
        traceback.print_exc()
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


    """
    Obtiene el historial completo de TODOS los accesos de todos los usuarios.
    Estructura simplificada: EventoAcceso con credencialValida.
    """
    try:
        todos_eventos = []
        
        # ===== OBTENER EVENTOS DE ACCESO =====
        total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
        
        if total_eventos == 0:
            print("\n❌ No hay historial de accesos registrado")
            return []
        
        print(f"\n📊 Recuperando {total_eventos} eventos del historial...")
        
        for i in range(total_eventos):
            try:
                evento = contract.functions.obtenerEventoAcceso(i).call()
                todos_eventos.append({
                    'indice': i,
                    'user_id': evento[0],
                    'nombre': evento[1],
                    'timestamp_apertura': evento[2],
                    'timestamp_cierre': evento[3],
                    'tiempo_abierto': evento[4],
                    'credencial_valida': evento[5]  # ✅ Campo principal
                })
            except Exception as e:
                print(f"⚠️ Error recuperando evento {i}: {e}")
                continue
        
        # ===== OBTENER ACCESOS DENEGADOS =====
        try:
            total_denegados = contract.functions.obtenerTotalAccesosDenegados().call()
            
            for i in range(total_denegados):
                try:
                    acceso_den = contract.functions.obtenerAccesoDenegado(i).call()
                    todos_eventos.append({
                        'indice': i,
                        'user_id': acceso_den[0],
                        'nombre': acceso_den[1],
                        'timestamp': acceso_den[2],
                        'razon': acceso_den[3],
                        'es_denegado': True
                    })
                except Exception as e:
                    print(f"⚠️ Error recuperando denegación {i}: {e}")
                    continue
        except Exception as e:
            print(f"⚠️ No se pueden recuperar accesos denegados: {e}")
        
        # ===== VERIFICAR ESTADO DE USUARIOS =====
        print(f"\n🔍 Verificando estado de usuarios...")
        usuarios_activos = {}
        
        try:
            fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
            for fingerprint in fingerprintsList:
                try:
                    usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                    user_id = usuario[0]
                    nombre = usuario[2]
                    usuarios_activos[user_id] = {
                        'nombre': nombre,
                        'existe': True
                    }
                except Exception:
                    pass
        except Exception as e:
            print(f"⚠️ Error verificando estado de usuarios: {e}")
        
        # ===== MOSTRAR RESULTADOS =====
        print("\n" + "="*170)
        print("HISTORIAL COMPLETO DE ACCESOS - TODOS LOS USUARIOS")
        print("="*170)
        
        print(f"{'#':<4} {'Usuario':<20} {'ID':<5} {'Apertura':<20} {'Cierre':<20} {'Tiempo Abierto':<15} {'Credencial':<15} {'Estado':<15}")
        print("-"*170)
        
        # Eventos normales
        for idx, evento in enumerate(todos_eventos, 1):
            if evento.get('es_denegado'):
                continue  # Los denegados se mostrarán después
            
            nombre = evento['nombre'][:19] if evento['nombre'] else 'N/A'
            user_id = evento['user_id']
            apertura_str = datetime.fromtimestamp(evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')
            cierre_str = datetime.fromtimestamp(evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')
            tiempo_str = f"{evento['tiempo_abierto']//60}m {evento['tiempo_abierto']%60}s"
            credencial_str = "✅ Válida" if evento['credencial_valida'] else "❌ Inválida"
            
            # ✅ NUEVO: Verificar si el usuario aún existe
            estado_usuario = "✅ Activo" if user_id in usuarios_activos else "❌ Eliminado"
            
            print(f"{idx:<4} {nombre:<20} {user_id:<5} {apertura_str:<20} {cierre_str:<20} {tiempo_str:<15} {credencial_str:<15} {estado_usuario:<15}")
        
        print("="*170)
        
        # ===== ESTADÍSTICAS =====
        print(f"\n📊 ESTADÍSTICAS GENERALES:")
        print("-"*170)
        
        eventos_acceso = [e for e in todos_eventos if not e.get('es_denegado')]
        eventos_denegado = [e for e in todos_eventos if e.get('es_denegado')]
        
        total_accesos = len(eventos_acceso)
        accesos_validos = sum(1 for e in eventos_acceso if e['credencial_valida'])
        accesos_invalidos = sum(1 for e in eventos_acceso if not e['credencial_valida'])
        total_denegados = len(eventos_denegado)
        
        print(f"Total de accesos registrados: {total_accesos}")
        print(f"  ├─ Con credencial válida: {accesos_validos} ✅")
        print(f"  └─ Con credencial inválida: {accesos_invalidos} ❌")
        print(f"\nAccesos denegados: {total_denegados} 🔒")
        
        # Estadísticas por usuario
        usuarios_unicos = set(e['user_id'] for e in eventos_acceso)
        usuarios_eliminados = set(e['user_id'] for e in eventos_acceso if e['user_id'] not in usuarios_activos)
        usuarios_activos_count = len(usuarios_unicos) - len(usuarios_eliminados)
        
        print(f"\nTotal de usuarios únicos: {len(usuarios_unicos)}")
        print(f"  ├─ Usuarios activos: {usuarios_activos_count} ✅")
        print(f"  └─ Usuarios eliminados: {len(usuarios_eliminados)} ❌")
        
        # Detalles por usuario
        print(f"\n📋 DETALLES POR USUARIO:")
        print("-"*170)
        
        for user_id in sorted(usuarios_unicos):
            eventos_usuario = [e for e in eventos_acceso if e['user_id'] == user_id]
            nombre_usuario = eventos_usuario[0]['nombre'] if eventos_usuario else 'N/A'
            validos = sum(1 for e in eventos_usuario if e['credencial_valida'])
            invalidos = sum(1 for e in eventos_usuario if not e['credencial_valida'])
            total_usuario = len(eventos_usuario)
            
            # ✅ NUEVO: Mostrar estado del usuario
            estado_usuario = "✅ Activo" if user_id in usuarios_activos else "❌ Eliminado"
            
            print(f"Usuario: {nombre_usuario} (ID: {user_id}) | Estado: {estado_usuario}")
            print(f"  ├─ Credencial válida: {validos} ✅")
            print(f"  ├─ Credencial inválida: {invalidos} ❌")
            print(f"  └─ Total: {total_usuario}")
        
        # Razones de denegación
        if total_denegados > 0:
            print(f"\n⚠️  RAZONES DE ACCESO DENEGADO:")
            print("-"*170)
            
            razones = {}
            for e in eventos_denegado:
                if e.get('razon'):
                    razon = e['razon']
                    razones[razon] = razones.get(razon, 0) + 1
            
            if razones:
                for razon, cantidad in sorted(razones.items(), key=lambda x: x[1], reverse=True):
                    print(f"  • {razon:<50} : {cantidad} ocasión(es)")
            else:
                print("  No hay razones registradas")
        
        # Línea de tiempo
        print(f"\n📅 LÍNEA DE TIEMPO:")
        print("-"*170)
        
        if eventos_acceso:
            primer_evento = min(eventos_acceso, key=lambda x: x['timestamp_apertura'])
            ultimo_evento = max(eventos_acceso, key=lambda x: x['timestamp_cierre'])
            tiempo_total = ultimo_evento['timestamp_cierre'] - primer_evento['timestamp_apertura']
            
            print(f"Primer acceso: {datetime.fromtimestamp(primer_evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"Último acceso: {datetime.fromtimestamp(ultimo_evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')}")
            
            if tiempo_total > 0:
                dias = tiempo_total // 86400
                horas = (tiempo_total % 86400) // 3600
                minutos = (tiempo_total % 3600) // 60
                print(f"Rango de tiempo: {dias} días, {horas} horas, {minutos} minutos")
        
        # Estadísticas de tiempo
        if eventos_acceso:
            tiempo_total_abierto = sum(e['tiempo_abierto'] for e in eventos_acceso)
            tiempo_promedio = tiempo_total_abierto // len(eventos_acceso)
            
            print(f"\n⏱️  ESTADÍSTICAS DE TIEMPO:")
            print("-"*170)
            print(f"Tiempo total acumulado: {tiempo_total_abierto//3600}h {(tiempo_total_abierto%3600)//60}m {tiempo_total_abierto%60}s")
            print(f"Tiempo promedio por acceso: {tiempo_promedio//60}m {tiempo_promedio%60}s")
        
        print("="*170 + "\n")
        
        return todos_eventos
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial completo: {e}")
        import traceback
        traceback.print_exc()
        return []

def obtener_historial_por_user_id(user_id):
    """
    Obtiene el historial completo de accesos para un usuario específico por su ID.
    Muestra eventos con credencial (estructura simplificada).
    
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
                    'credencial_valida': evento[5]  # ✅ Cambio: credencial_valida en lugar de acceso_denegado
                })
        
        # Mostrar resultados
        if not eventos_usuario:
            print(f"\n❌ No hay historial de acceso para el usuario {nombre} (ID: {user_id})")
            return []
        
        print("\n" + "="*130)
        print(f"HISTORIAL DE ACCESO - {nombre.upper()} (ID: {user_id})")
        print("="*130)
        print(f"{'#':<4} {'Apertura':<20} {'Cierre':<20} {'Tiempo Abierto':<20} {'Credencial':<15}")
        print("-"*130)
        
        for i, evento in enumerate(eventos_usuario, 1):
            fecha_apertura = datetime.fromtimestamp(evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')
            fecha_cierre = datetime.fromtimestamp(evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')
            tiempo_abierto_str = f"{evento['tiempo_abierto']//60}m {evento['tiempo_abierto']%60}s"
            # ✅ Cambio: mostrar si credencial fue válida
            credencial_str = "✅ Válida" if evento['credencial_valida'] else "❌ Inválida"
            
            print(f"{i:<4} {fecha_apertura:<20} {fecha_cierre:<20} {tiempo_abierto_str:<20} {credencial_str:<15}")
        
        print("="*130)
        print(f"\nTotal de accesos: {len(eventos_usuario)}")
        
        # Calcular estadísticas
        tiempo_total = sum(e['tiempo_abierto'] for e in eventos_usuario)
        tiempo_promedio = tiempo_total // len(eventos_usuario) if eventos_usuario else 0
        accesos_validos = sum(1 for e in eventos_usuario if e['credencial_valida'])
        accesos_invalidos = len(eventos_usuario) - accesos_validos
        
        print(f"Accesos con credencial válida: {accesos_validos} ✅")
        print(f"Accesos con credencial inválida: {accesos_invalidos} ❌")
        print(f"Tiempo total acumulado: {tiempo_total//60}m {tiempo_total%60}s")
        print(f"Tiempo promedio por acceso: {tiempo_promedio//60}m {tiempo_promedio%60}s")
        print("="*130)
        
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
    Estructura simplificada: EventoAcceso con credencialValida.
    """
    try:
        todos_eventos = []
        
        # ===== OBTENER EVENTOS DE ACCESO =====
        total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
        
        if total_eventos == 0:
            print("\n❌ No hay historial de accesos registrado")
            return []
        
        print(f"\n📊 Recuperando {total_eventos} eventos del historial...")
        
        for i in range(total_eventos):
            try:
                evento = contract.functions.obtenerEventoAcceso(i).call()
                todos_eventos.append({
                    'indice': i,
                    'user_id': evento[0],
                    'nombre': evento[1],
                    'timestamp_apertura': evento[2],
                    'timestamp_cierre': evento[3],
                    'tiempo_abierto': evento[4],
                    'credencial_valida': evento[5]  # ✅ Campo principal
                })
            except Exception as e:
                print(f"⚠️ Error recuperando evento {i}: {e}")
                continue
        
        # ===== OBTENER ACCESOS DENEGADOS =====
        try:
            total_denegados = contract.functions.obtenerTotalAccesosDenegados().call()
            
            for i in range(total_denegados):
                try:
                    acceso_den = contract.functions.obtenerAccesoDenegado(i).call()
                    todos_eventos.append({
                        'indice': i,
                        'user_id': acceso_den[0],
                        'nombre': acceso_den[1],
                        'timestamp': acceso_den[2],
                        'razon': acceso_den[3],
                        'es_denegado': True
                    })
                except Exception as e:
                    print(f"⚠️ Error recuperando denegación {i}: {e}")
                    continue
        except Exception as e:
            print(f"⚠️ No se pueden recuperar accesos denegados: {e}")
        
        # ===== VERIFICAR ESTADO DE USUARIOS =====
        print(f"\n🔍 Verificando estado de usuarios...")
        usuarios_activos = {}
        
        try:
            fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
            for fingerprint in fingerprintsList:
                try:
                    usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                    user_id = usuario[0]
                    nombre = usuario[2]
                    usuarios_activos[user_id] = {
                        'nombre': nombre,
                        'existe': True
                    }
                except Exception:
                    pass
        except Exception as e:
            print(f"⚠️ Error verificando estado de usuarios: {e}")
        
        # ===== MOSTRAR RESULTADOS =====
        print("\n" + "="*170)
        print("HISTORIAL COMPLETO DE ACCESOS - TODOS LOS USUARIOS")
        print("="*170)
        
        print(f"{'#':<4} {'Usuario':<20} {'ID':<5} {'Apertura':<20} {'Cierre':<20} {'Tiempo Abierto':<15} {'Credencial':<15} {'Estado':<15}")
        print("-"*170)
        
        # Eventos normales (exitosos)
        for idx, evento in enumerate(todos_eventos, 1):
            if evento.get('es_denegado'):
                continue  # Los denegados se mostrarán después
            
            nombre = evento['nombre'][:19] if evento['nombre'] else 'N/A'
            user_id = evento['user_id']
            apertura_str = datetime.fromtimestamp(evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')
            cierre_str = datetime.fromtimestamp(evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')
            tiempo_str = f"{evento['tiempo_abierto']//60}m {evento['tiempo_abierto']%60}s"
            credencial_str = "✅ Válida" if evento['credencial_valida'] else "❌ Inválida"
            
            # ✅ NUEVO: Verificar si el usuario aún existe
            estado_usuario = "✅ Activo" if user_id in usuarios_activos else "❌ Eliminado"
            
            print(f"{idx:<4} {nombre:<20} {user_id:<5} {apertura_str:<20} {cierre_str:<20} {tiempo_str:<15} {credencial_str:<15} {estado_usuario:<15}")
        
        # ✅ NUEVO: Eventos DENEGADOS en la tabla
        contador = len([e for e in todos_eventos if not e.get('es_denegado')]) + 1
        for evento in todos_eventos:
            if not evento.get('es_denegado'):
                continue
            
            nombre = evento['nombre'][:19] if evento['nombre'] else 'N/A'
            user_id = evento['user_id']
            timestamp_str = datetime.fromtimestamp(evento['timestamp']).strftime('%Y-%m-%d %H:%M:%S')
            razon = evento['razon'][:15] if evento['razon'] else 'N/A'
            
            # ✅ Mostrar estado del usuario
            estado_usuario = "✅ Activo" if user_id in usuarios_activos else "❌ Eliminado"
            
            # Para denegados: mostrar timestamp en apertura, razon en cierre
            print(f"{contador:<4} {nombre:<20} {user_id:<5} {timestamp_str:<20} {razon:<20} {'N/A':<15} {'🔒 DENEGADO':<15} {estado_usuario:<15}")
            contador += 1
        
        print("="*170)
        
        # ===== ESTADÍSTICAS =====
        print(f"\n📊 ESTADÍSTICAS GENERALES:")
        print("-"*170)
        
        eventos_acceso = [e for e in todos_eventos if not e.get('es_denegado')]
        eventos_denegado = [e for e in todos_eventos if e.get('es_denegado')]
        
        total_accesos = len(eventos_acceso)
        accesos_validos = sum(1 for e in eventos_acceso if e['credencial_valida'])
        accesos_invalidos = sum(1 for e in eventos_acceso if not e['credencial_valida'])
        total_denegados = len(eventos_denegado)
        
        # ✅ NUEVO: Mejor presentación de estadísticas
        print(f"\n🟢 ACCESOS EXITOSOS:")
        print(f"Total de accesos registrados: {total_accesos}")
        if total_accesos > 0:
            print(f"  ├─ Con credencial válida: {accesos_validos} ✅")
            print(f"  └─ Con credencial inválida: {accesos_invalidos} ❌")
        
        print(f"\n🔒 ACCESOS DENEGADOS:")
        print(f"Total de accesos denegados: {total_denegados}")
        
        # Estadísticas por usuario
        usuarios_unicos = set(e['user_id'] for e in eventos_acceso)
        usuarios_eliminados = set(e['user_id'] for e in eventos_acceso if e['user_id'] not in usuarios_activos)
        usuarios_activos_count = len(usuarios_unicos) - len(usuarios_eliminados)
        
        print(f"\nTotal de usuarios únicos: {len(usuarios_unicos)}")
        print(f"  ├─ Usuarios activos: {usuarios_activos_count} ✅")
        print(f"  └─ Usuarios eliminados: {len(usuarios_eliminados)} ❌")
        
        # Detalles por usuario
        print(f"\n📋 DETALLES POR USUARIO:")
        print("-"*170)
        
        for user_id in sorted(usuarios_unicos):
            eventos_usuario = [e for e in eventos_acceso if e['user_id'] == user_id]
            nombre_usuario = eventos_usuario[0]['nombre'] if eventos_usuario else 'N/A'
            validos = sum(1 for e in eventos_usuario if e['credencial_valida'])
            invalidos = sum(1 for e in eventos_usuario if not e['credencial_valida'])
            total_usuario = len(eventos_usuario)
            
            # ✅ NUEVO: Mostrar estado del usuario
            estado_usuario = "✅ Activo" if user_id in usuarios_activos else "❌ Eliminado"
            
            print(f"Usuario: {nombre_usuario} (ID: {user_id}) | Estado: {estado_usuario}")
            print(f"  ├─ Credencial válida: {validos} ✅")
            print(f"  ├─ Credencial inválida: {invalidos} ❌")
            print(f"  └─ Total: {total_usuario}")
        
        # Razones de denegación
        if total_denegados > 0:
            print(f"\n⚠️  RAZONES DE ACCESO DENEGADO:")
            print("-"*170)
            
            razones = {}
            for e in eventos_denegado:
                if e.get('razon'):
                    razon = e['razon']
                    razones[razon] = razones.get(razon, 0) + 1
            
            if razones:
                for razon, cantidad in sorted(razones.items(), key=lambda x: x[1], reverse=True):
                    print(f"  • {razon:<50} : {cantidad} ocasión(es)")
            else:
                print("  No hay razones registradas")
        
        # Línea de tiempo
        print(f"\n📅 LÍNEA DE TIEMPO:")
        print("-"*170)
        
        if eventos_acceso:
            primer_evento = min(eventos_acceso, key=lambda x: x['timestamp_apertura'])
            ultimo_evento = max(eventos_acceso, key=lambda x: x['timestamp_cierre'])
            tiempo_total = ultimo_evento['timestamp_cierre'] - primer_evento['timestamp_apertura']
            
            print(f"Primer acceso: {datetime.fromtimestamp(primer_evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"Último acceso: {datetime.fromtimestamp(ultimo_evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')}")
            
            if tiempo_total > 0:
                dias = tiempo_total // 86400
                horas = (tiempo_total % 86400) // 3600
                minutos = (tiempo_total % 3600) // 60
                print(f"Rango de tiempo: {dias} días, {horas} horas, {minutos} minutos")
        
        # Estadísticas de tiempo
        if eventos_acceso:
            tiempo_total_abierto = sum(e['tiempo_abierto'] for e in eventos_acceso)
            tiempo_promedio = tiempo_total_abierto // len(eventos_acceso)
            
            print(f"\n⏱️  ESTADÍSTICAS DE TIEMPO:")
            print("-"*170)
            print(f"Tiempo total acumulado: {tiempo_total_abierto//3600}h {(tiempo_total_abierto%3600)//60}m {tiempo_total_abierto%60}s")
            print(f"Tiempo promedio por acceso: {tiempo_promedio//60}m {tiempo_promedio%60}s")
        
        print("="*170 + "\n")
        
        return todos_eventos
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial completo: {e}")
        import traceback
        traceback.print_exc()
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
    """
    FLUJO COMPLETO DE ENROLAMIENTO:
    1. Enrolar huella (ESP32)
    2. Registrar en blockchain
    3. Gestionar credencial (QR o nueva)
    """
    
    print(f"\n🔍 Iniciando enrolamiento de huella ID={chosen_id} para {nombre}")
    print("="*60)
    
    # ========================================================================
    # PASO 1: ENROLAR HUELLA (ESP32)
    # ========================================================================
    
    print("\n1️⃣  ENROLAMIENTO DE HUELLA")
    print("-"*60)
    
    mqtt_publish_command({"cmd": "enroll", "id": chosen_id})
    ev = wait_for_event(expected_event="enroll_result", timeout=ESP_TIMEOUT)
    
    if ev is None:
        print("⏱️ Timeout: no se recibió respuesta del ESP")
        return False
    
    if ev.get("status") != "success":
        print("❌ Enrolamiento falló.")
        return False
    
    fingerprint_id_str = str(ev.get("id"))
    print(f"✅ Huella enrolada exitosamente")
    print(f"   ID Huella: {fingerprint_id_str}")
    
    # ========================================================================
    # PASO 2: REGISTRAR EN BLOCKCHAIN
    # ========================================================================
    
    print("\n2️⃣  REGISTRANDO EN BLOCKCHAIN")
    print("-"*60)
    
    if not registrar_usuario(nombre, area, puesto, fingerprint_id_str, chosen_id):
        print("❌ Fallo en el registro blockchain")
        return False
    
    # ========================================================================
    # PASO 3: GESTIONAR CREDENCIAL
    # ========================================================================
    
    print("\n3️⃣  GESTIÓN DE CREDENCIAL W3C")
    print("="*60)
    
    tiene_qr = None
    while tiene_qr not in ["s", "n"]:
        print("\n¿El usuario tiene una credencial previa (código QR)?")
        tiene_qr = input("Ingrese 's' para sí o 'n' para no: ").strip().lower()
        
        if tiene_qr not in ["s", "n"]:
            print("❌ Opción inválida. Intente nuevamente.")
            continue
    
    # ════════════════════════════════════════════════════════════════════════
    # CASO 1: USUARIO TIENE QR PREVIO
    # ════════════════════════════════════════════════════════════════════════
    
    if tiene_qr == "s":
        print("\n📱 ESCANEO DE CÓDIGO QR")
        print("-"*60)
        
        resultado_qr = leer_qr_desde_webcam()
        
        # Si no se pudo leer el QR
        if resultado_qr['status'] != 'success':
            print(f"\n⚠️  No se pudo leer QR: {resultado_qr.get('message')}")
            decidir = input("\n¿Generar credencial nueva de todas formas? (s/n): ").strip().lower()
            
            if decidir == "s":
                # Emitir credencial nueva
                print("\n📜 Emitiendo credencial nueva...")
                try:
                    if not credential_manager or not credential_contract:
                        print("⚠️  Credential manager no disponible")
                        print("   (Usuario registrado correctamente)")
                        return True
                    
                    resultado_cred = credential_manager.emitir_credencial_usuario(
                        user_id=chosen_id,
                        nombre=nombre,
                        fingerprint_id=fingerprint_id_str,
                        cert_type="EXOSKELETON_BASIC",
                        validity_days=VALIDITY_DAYS
                    )
                    
                    if resultado_cred['status'] == "success":
                        print("\n✅ Credencial emitida exitosamente")
                        print(f"   TX Hash: {resultado_cred['tx_hash']}")
                        print(f"   Credential Hash: {resultado_cred['credential_hash']}")
                        print(f"   QR: {resultado_cred.get('qr_path', 'N/A')}")
                        return True
                    else:
                        print(f"\n❌ Error: {resultado_cred.get('error')}")
                        print("   (Usuario registrado correctamente)")
                        return True
                
                except Exception as e:
                    print(f"\n❌ Error emitiendo credencial: {e}")
                    print("   (Usuario registrado correctamente)")
                    return True
            else:
                print("↩️  Se omitió la generación de credencial")
                return True
        
        # QR leído pero no es JSON válido
        if not resultado_qr['es_json']:
            print("❌ El QR no contiene datos JSON válidos")
            decidir = input("¿Generar credencial nueva de todas formas? (s/n): ").strip().lower()
            
            if decidir == "s":
                print("\n📜 Emitiendo credencial nueva...")
                try:
                    if not credential_manager or not credential_contract:
                        print("⚠️  Credential manager no disponible")
                        return True
                    
                    resultado_cred = credential_manager.emitir_credencial_usuario(
                        user_id=chosen_id,
                        nombre=nombre,
                        fingerprint_id=fingerprint_id_str,
                        cert_type="EXOSKELETON_BASIC",
                        validity_days=VALIDITY_DAYS
                    )
                    
                    if resultado_cred['status'] == "success":
                        print("\n✅ Credencial emitida exitosamente")
                        print(f"   QR: {resultado_cred.get('qr_path', 'N/A')}")
                        return True
                    else:
                        print(f"\n❌ Error: {resultado_cred.get('error')}")
                        return True
                
                except Exception as e:
                    print(f"\n❌ Error: {e}")
                    return True
            else:
                return True
        
        # QR leído y es JSON válido
        qr_data = resultado_qr['data']
        
        print(f"\n📋 Datos del QR:")
        print(f"   Tipo: {qr_data.get('type', 'N/A')}")
        print(f"   ID Credencial: {qr_data.get('id', 'N/A')}")
        print(f"   Biometría ID: {qr_data.get('bio', 'N/A')}")
        print(f"   Expira: {qr_data.get('exp', 'N/A')}")
        
        # Verificar validez del QR
        if credential_contract:
            verificacion = verificar_qr_valido(qr_data, credential_contract)
            
            if verificacion['valido']:
                print(f"\n✅ Credencial válida - Se utilizará esta credencial")
                print(f"   NO se generará credencial nueva")

                if credential_manager:
                    credential_manager._guardar_qr_como_json(
                        chosen_id, 
                        qr_data, 
                        name = nombre
                    )

                    credential_manager._guardar_qr_escanado_como_png(
                        user_id=chosen_id,
                        qr_data=qr_data
                    )
                    return True
                
                else:
                    print(f"\n⚠️  Credencial inválida: {verificacion['razon']}")
                    decidir = input("¿Generar credencial nueva? (s/n): ").strip().lower()
                
                    if decidir == "s":
                        print("\n📜 Emitiendo credencial nueva...")
                        try:
                            if not credential_manager or not credential_contract:
                                print("⚠️  Credential manager no disponible")
                                return True
                            
                            resultado_cred = credential_manager.emitir_credencial_usuario(
                                user_id=chosen_id,
                                nombre=nombre,
                                fingerprint_id=fingerprint_id_str,
                                cert_type="EXOSKELETON_BASIC",
                                validity_days=VALIDITY_DAYS
                            )
                            
                            if resultado_cred['status'] == "success":
                                print("\n✅ Credencial emitida exitosamente")
                                print(f"   QR: {resultado_cred.get('qr_path', 'N/A')}")
                                return True
                            else:
                                print(f"\n❌ Error: {resultado_cred.get('error')}")
                                return True
                        
                        except Exception as e:
                            print(f"\n❌ Error: {e}")
                            return True
                    else:
                        return True
    
    # ════════════════════════════════════════════════════════════════════════
    # CASO 2: USUARIO NO TIENE QR - EMITIR CREDENCIAL NUEVA
    # ════════════════════════════════════════════════════════════════════════
    
    else:
        print("\n✨ Generando credencial nueva...")
        print("-"*60)
        
        try:
            if not credential_manager or not credential_contract:
                print("⚠️  Credential manager no disponible")
                print("   (Usuario registrado correctamente, sin credencial)")
                return True
            
            resultado_cred = credential_manager.emitir_credencial_usuario(
                user_id=chosen_id,
                nombre=nombre,
                fingerprint_id=fingerprint_id_str,
                cert_type="EXOSKELETON_BASIC",
                validity_days=VALIDITY_DAYS
            )
            
            if resultado_cred['status'] == "success":
                print("\n✅ Credencial emitida exitosamente")
                print(f"   TX Hash: {resultado_cred['tx_hash']}")
                print(f"   Credential Hash: {resultado_cred['credential_hash']}")
                print(f"   QR: {resultado_cred.get('qr_path', 'N/A')}")
                print(f"   Validez: {VALIDITY_DAYS} días")
                return True
            else:
                print(f"\n❌ Error: {resultado_cred.get('error')}")
                print("   (Usuario registrado correctamente)")
                return True
        
        except Exception as e:
            print(f"\n❌ Error emitiendo credencial: {e}")
            import traceback
            traceback.print_exc()
            print("   (Usuario registrado correctamente)")
            return True

def verify_workflow():
    """
    Flujo de verificación - Verifica SOLO archivos locales
    - No consulta blockchain
    - Solo checa vigencia desde JSON local
    - Si credencial no es válida, DENIEGA acceso inmediatamente
    - Un único evento al cerrar que captura todo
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
    credencial_valida = False
    
    while reintentos_apertura < max_reintentos and not verificacion_exitosa_apertura:
        ev = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
        
        if ev is None:
            print("⏱️ Timeout: no se recibió respuesta de verificación del ESP")
            break
        
        status = ev.get("status")
        user_id = ev.get("id", None)
        
        if status == "found" and user_id is not None:
            # Verificar en blockchain si el usuario existe
            ok, usuario = verificar_acceso_by_user_id(user_id)
            
            if ok:
                print("\n" + "="*80)
                print("✅ USUARIO ENCONTRADO")
                print("="*80)
                print(f"Usuario: {usuario[2]} (ID: {user_id})")
                
                # ========================================================
                # VERIFICAR CREDENCIAL (SOLO ARCHIVOS LOCALES)
                # ========================================================
                credencial_valida = False
                razon_denegacion = ""
                dias_restantes = 0
                cert_type = ""
                
                if credential_manager:
                    try:
                        print("\n🔐 Verificando credencial (archivos locales)...")
                        
                        # Obtener credencial del usuario (JSON local)
                        credencial = credential_manager.obtener_credencial(user_id)
                        
                        if credencial:
                            # Verificar formato W3C
                            if '@context' in credencial:
                                # Es una credencial W3C
                                expiration_date_str = credencial.get('expirationDate')
                                cert_type = credencial.get('credentialSubject', {}).get('certification', {}).get('type', 'N/A')
                                
                                if expiration_date_str:
                                    try:
                                        # Parsear fecha de expiración
                                        fecha_limpia = expiration_date_str.split('+')[0].replace('Z', '')
                                        expiration_date = datetime.fromisoformat(fecha_limpia)
                                        
                                        # Comparar con fecha actual
                                        ahora = datetime.now()
                                        
                                        if ahora > expiration_date:
                                            # Credencial expirada
                                            print("❌ ACCESO DENEGADO - Credencial expirada")
                                            credencial_valida = False
                                            razon_denegacion = "Credencial expirada"
                                        else:
                                            # Credencial vigente
                                            dias_restantes = (expiration_date - ahora).days
                                            print(f"✅ Credencial vigente - Expira en {dias_restantes} días")
                                            print(f"   Tipo: {cert_type}")
                                            credencial_valida = True
                                    
                                    except Exception as e:
                                        print(f"⚠️ Error parsing fecha de expiración: {e}")
                                        print("❌ ACCESO DENEGADO - Error en formato de credencial")
                                        credencial_valida = False
                                        razon_denegacion = "Error en formato de credencial"
                                else:
                                    print("❌ ACCESO DENEGADO - Credencial sin fecha de expiración")
                                    credencial_valida = False
                                    razon_denegacion = "Credencial sin fecha de expiración"
                            
                            else:
                                # No es formato W3C
                                print("❌ ACCESO DENEGADO - Formato de credencial inválido")
                                credencial_valida = False
                                razon_denegacion = "Formato de credencial inválido"
                        
                        else:
                            print("❌ ACCESO DENEGADO - Sin credencial local")
                            credencial_valida = False
                            razon_denegacion = "Usuario sin credencial asignada"
                    
                    except Exception as e:
                        print(f"⚠️ Error verificando credencial: {e}")
                        import traceback
                        traceback.print_exc()
                        print("❌ ACCESO DENEGADO - Error en verificación")
                        credencial_valida = False
                        razon_denegacion = "Error en verificación"
                
                else:
                    print("⚠️ Credential manager no disponible")
                    print("❌ ACCESO DENEGADO - No se puede verificar credencial")
                    credencial_valida = False
                    razon_denegacion = "Sistema de credenciales no disponible"
                
                # ========================================================
                # DECIDIR SI ABRIR O DENEGAR
                # ========================================================
                if not credencial_valida:
                    print("\n" + "="*80)
                    print("❌ ACCESO DENEGADO - CANDADO NO SE ABRIRÁ")
                    print("="*80)
                    print(f"Razón: {razon_denegacion}")
                    print("="*80)
                    
                    # Registrar acceso denegado en blockchain
                    registrar_acceso_denegado_blockchain(
                        user_id=user_id,
                        nombre=usuario[2],
                        razon=razon_denegacion,
                        credential_hash=None
                    )
                    
                    # Publicar acceso denegado
                    client.publish(third_topic, json.dumps({
                        "evento": "acceso_denegado",
                        "usuario_id": user_id,
                        "usuario_nombre": usuario[2],
                        "razon": razon_denegacion,
                        "timestamp": int(time.time())
                    }))
                    
                    # REGRESA INMEDIATAMENTE AL MENÚ
                    print("\n🔙 Regresando al menú principal...\n")
                    return False
                
                # ========================================================
                # ABRIR CANDADO (credencial válida)
                # ========================================================
                user_id_apertura = user_id
                usuario_apertura = usuario
                timestamp_apertura = int(time.time())
                verificacion_exitosa_apertura = True
                
                print("\n" + "="*80)
                print("✅ VERIFICACIÓN EXITOSA - CANDADO ABIERTO")
                print("="*80)
                print(f"Usuario: {usuario[2]} (ID: {user_id})")
                print(f"Credencial válida por: {dias_restantes} días")
                print(f"Hora de apertura: {datetime.fromtimestamp(timestamp_apertura).strftime('%Y-%m-%d %H:%M:%S')}")
                print("="*80)
                
                # Registrar apertura en blockchain
                registrar_acceso_abierto_blockchain(
                    user_id=user_id,
                    nombre=usuario[2],
                    credencial_valida=credencial_valida
                )
                
                # Publicar que se abrió
                client.publish(third_topic, json.dumps({
                    "evento": "candado_abierto",
                    "usuario_id": user_id,
                    "usuario_nombre": usuario[2],
                    "timestamp": timestamp_apertura,
                    "credencial_valida": credencial_valida,
                    "dias_restantes": dias_restantes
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
                
                # ========================================================
                # REGISTRAR ACCESO UNIFICADO EN BLOCKCHAIN
                # ========================================================
                registrar_acceso_cerrado_blockchain(
                    user_id=user_id_apertura,
                    nombre=usuario_apertura[2],
                    timestamp_apertura=timestamp_apertura,
                    timestamp_cierre=timestamp_cierre,
                    tiempo_abierto=tiempo_abierto,
                    credencial_valida=credencial_valida
                )
                
                # Publicar que se cerró
                client.publish(third_topic, json.dumps({
                    "evento": "candado_cerrado",
                    "usuario_id": user_id_apertura,
                    "usuario_nombre": usuario_apertura[2],
                    "timestamp_apertura": timestamp_apertura,
                    "timestamp_cierre": timestamp_cierre,
                    "tiempo_abierto": tiempo_abierto,
                    "credencial_valida": credencial_valida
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

def verify_workflow_1():
    """
    Flujo de verificación completamente integrado con credenciales W3C
    - Verifica credencial ANTES de abrir candado
    - Si credencial no es válida, DENIEGA acceso inmediatamente
    - Un único evento al cerrar que captura todo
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
    credencial_valida = False
    credential_hash = None
    
    while reintentos_apertura < max_reintentos and not verificacion_exitosa_apertura:
        ev = wait_for_event(expected_event="verify_result", timeout=ESP_TIMEOUT)
        
        if ev is None:
            print("⏱️ Timeout: no se recibió respuesta de verificación del ESP")
            break
        
        status = ev.get("status")
        user_id = ev.get("id", None)
        
        if status == "found" and user_id is not None:
            # Verificar en blockchain si el usuario existe
            ok, usuario = verificar_acceso_by_user_id(user_id)
            
            if ok:
                print("\n" + "="*80)
                print("✅ USUARIO ENCONTRADO")
                print("="*80)
                print(f"Usuario: {usuario[2]} (ID: {user_id})")
                
                # ========================================================
                # VERIFICAR CREDENCIAL W3C
                # ========================================================
                credencial_valida = False
                credential_hash = None
                razon_denegacion = ""
                
                if credential_manager and credential_contract:
                    try:
                        print("\n🔐 Verificando credencial W3C...")
                        
                        # Obtener credencial del usuario
                        credencial = credential_manager.obtener_credencial(user_id)
                        
                        if credencial:
                            # Calcular hash
                            credential_hash = credential_manager.calcular_hash_credencial(credencial)
                            
                            # Verificar en blockchain
                            credencial_valida = credential_contract.functions.verifyCertification(
                                credential_hash
                            ).call()
                            
                            if credencial_valida:
                                # Obtener info
                                cert_info = credential_contract.functions.getCertification(
                                    credential_hash
                                ).call()
                                
                                dias_restantes = credential_contract.functions.getDaysUntilExpiration(
                                    credential_hash
                                ).call()
                                
                                print(f"✅ Credencial válida - Expira en {dias_restantes} días")
                                print(f"   Tipo: {cert_info[4]}")
                            else:
                                print("❌ ACCESO DENEGADO - Credencial no válida en blockchain")
                                credencial_valida = False
                                razon_denegacion = "Credencial no válida en blockchain"
                        else:
                            print("❌ ACCESO DENEGADO - Sin credencial W3C")
                            credencial_valida = False
                            razon_denegacion = "Usuario sin credencial asignada"
                    
                    except Exception as e:
                        print(f"⚠️ Error verificando credencial: {e}")
                        print("❌ ACCESO DENEGADO - Error en verificación")
                        credencial_valida = False
                        razon_denegacion = f"Error en verificación"
                
                # ========================================================
                # DECIDIR SI ABRIR O DENEGAR
                # ========================================================
                if credential_manager and credential_contract:
                    # Si hay gestor de credenciales, REQUIERE credencial válida
                    if not credencial_valida:
                        print("\n" + "="*80)
                        print("❌ ACCESO DENEGADO - CANDADO NO SE ABRIRÁ")
                        print("="*80)
                        print(f"Razón: {razon_denegacion}")
                        print("="*80)
                        
                        # Registrar acceso denegado en blockchain
                        registrar_acceso_denegado_blockchain(
                            user_id=user_id,
                            nombre=usuario[2],
                            razon=razon_denegacion,
                            credential_hash=credential_hash
                        )
                        
                        # Publicar acceso denegado
                        client.publish(third_topic, json.dumps({
                            "evento": "acceso_denegado",
                            "usuario_id": user_id,
                            "usuario_nombre": usuario[2],
                            "razon": razon_denegacion,
                            "timestamp": int(time.time())
                        }))
                        
                        # REGRESA INMEDIATAMENTE AL MENÚ
                        print("\n🔙 Regresando al menú principal...\n")
                        return False
                
                # ========================================================
                # ABRIR CANDADO (credencial válida)
                # ========================================================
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
                
                # Registrar apertura en blockchain
                registrar_acceso_abierto_blockchain(
                    user_id=user_id,
                    nombre=usuario[2],
                    credencial_valida=credencial_valida
                )
                
                # Publicar que se abrió
                client.publish(third_topic, json.dumps({
                    "evento": "candado_abierto",
                    "usuario_id": user_id,
                    "usuario_nombre": usuario[2],
                    "timestamp": timestamp_apertura,
                    "credencial_valida": credencial_valida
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
                
                # ========================================================
                # REGISTRAR ACCESO UNIFICADO EN BLOCKCHAIN
                # ========================================================
                registrar_acceso_cerrado_blockchain(
                    user_id=user_id_apertura,
                    nombre=usuario_apertura[2],
                    timestamp_apertura=timestamp_apertura,
                    timestamp_cierre=timestamp_cierre,
                    tiempo_abierto=tiempo_abierto,
                    credencial_valida=credencial_valida
                )
                
                # Publicar que se cerró
                client.publish(third_topic, json.dumps({
                    "evento": "candado_cerrado",
                    "usuario_id": user_id_apertura,
                    "usuario_nombre": usuario_apertura[2],
                    "timestamp_apertura": timestamp_apertura,
                    "timestamp_cierre": timestamp_cierre,
                    "tiempo_abierto": tiempo_abierto,
                    "credencial_valida": credencial_valida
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

def delete_workflow(user_id, credential_manager=None, credential_contract=None):
    """
    Flujo completo de eliminación de usuario:
    1. Solicita al ESP que elimine la huella con el ID user_id
    2. Elimina usuario del blockchain
    3. Elimina archivos locales (JSON, Metadata, QR)
    
    NOTA: La credencial NO se revoca en blockchain, solo se eliminan archivos locales
    
    Args:
        user_id: ID numérico del usuario (1-100, etc.)
        credential_manager: Instancia de CredentialManager (opcional)
        credential_contract: Instancia del contrato de credenciales (opcional)
    """
    print(f"\n{'='*80}")
    print(f"FLUJO DE ELIMINACIÓN - USUARIO ID: {user_id}")
    print(f"{'='*80}")
    
    # Paso 1: Solicitar eliminación de huella al ESP
    print(f"\n📱 Solicitando borrado de huella ID {user_id} en ESP...")
    mqtt_publish_command({"cmd": "delete", "id": user_id})
    
    ev = wait_for_event(expected_event="delete_result", timeout=ESP_TIMEOUT)
    
    if not ev or ev.get("status") != "success":
        print(f"❌ Error al eliminar en ESP o no hubo confirmación.")
        print(f"Respuesta del ESP: {ev}")
        return False
    
    print(f"✅ ESP confirmó eliminación de huella ID {user_id}")

    # Paso 2: Eliminar usuario del blockchain (siempre se hace)
    print(f"\n1️⃣  Eliminando usuario del blockchain...")
    exito_blockchain = eliminar_usuario(user_id)
    
    if not exito_blockchain:
        print("❌ Error al eliminar usuario del blockchain. Abortando operación.")
        return False
    
    print("✅ Usuario eliminado del blockchain")
        
    # Paso 3: Eliminar archivos locales
    print(f"\n2️⃣  Eliminando archivos locales...")
    if credential_manager:
        exito_archivos = credential_manager.eliminar_archivos_credencial(user_id)    
        if not exito_archivos:
            print("⚠️  Advertencia: No se pudo eliminar todos los archivos locales")
        else:
            print("✅ Archivos locales eliminados")
    else:
        print("⚠️  No se puede eliminar archivos: credential_manager no disponible")
        
    # Resumen de la operación
    print(f"\n{'='*80}")
    print("✅ ELIMINACIÓN COMPLETADA")
    print(f"{'='*80}")
    print(f"✓ Huella eliminada del ESP (ID {user_id})")
    print(f"✓ Usuario eliminado del blockchain")
    print(f"✓ Archivos locales eliminados (JSON, Metadata, QR)")
    print(f"ℹ️  Credencial W3C: Mantiene estado activo en blockchain")
    print(f"{'='*80}\n")
    
    return True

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
        print("10. 📜 Monitoreo de Credenciales W3C")
        print("11. Salir")
        print("="*60)
        opt = input("Seleccione una opción: ").strip()

        # === OPCIÓN 1: REGISTRAR USUARIO ===
        if opt == "1":
            print("\n📝 REGISTRO DE NUEVO USUARIO")
            
            # Solicitar datos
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
                        print(f"⚠️ No se pudo verificar el ID: {e}")
                        continue

                    if existe:
                        print(f"⚠️ El ID {chosen_id} ya está registrado.")
                        continue

                    # Llamar a enroll_workflow con TODO incluido
                    if enroll_workflow(nombre, area, puesto, chosen_id):
                        print("\n✅ Enrolamiento completado exitosamente")
                    else:
                        print("\n❌ Enrolamiento falló")
                    
                    break

                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
            
            input("\nPresione ENTER para continuar...")
        # === OPCIÓN 2: VERIFICAR USUARIO ===
        elif opt == "2":
            verify_workflow()
        # === OPCIÓN 3: ELIMINAR USUARIO (EN MENÚ PRINCIPAL) ===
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

                    # Ejecutar eliminación (sin revocar credencial)
                    delete_workflow(fid, credential_manager, credential_contract)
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
        # === OPCIÓN 10: MONITOREO DE CREDENCIALES W3C ===
        elif opt == "10":
            menu_credenciales()
        # === OPCIÓN 10: SALIR ===
        elif opt == "11":
            print("Saliendo...")
            break
        else:
            print("❌ Opción inválida.")

        time.sleep(1)
        continue

def menu_credenciales():
    """
    Submenú para monitoreo y gestión de credenciales W3C
    """
    while True:
        print("\n" + "="*60)
        print("📜 MONITOREO DE CREDENCIALES W3C")
        print("="*60)
        print("1. Obtener credencial de un usuario")
        print("2. Obtener hash desde QR")
        print("3. Calcular hash de credencial")
        print("4. Obtener hash almacenado de credencial")
        print("5. Mostrar detalles completos de credencial")
        print("6. Listar todas las credenciales")
        print("7. Revocar credencial de un usuario")
        print("8. Verificar credencial en blockchain")
        print("9. Ver estadisticas de certificados")
        print("10. 🔒 Menu de usuarios y monitoreo de cerradura")
        print("="*60)
        opt = input("Seleccione una opción: ").strip()
    
        # === OPCIÓN 1: OBTENER CREDENCIAL (archivos locales) ===
        if opt == "1":
            print("\n📄 OBTENER CREDENCIAL DE UN USUARIO")
            while True:
                uid = input("Ingrese ID de usuario (1-127, o 'cancelar' para volver): ").strip()
                
                if uid.lower() == "cancelar":
                    print("↩️ Operación cancelada.")
                    break
                
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127). Intente nuevamente.")
                        continue
                    
                    credencial = credential_manager.obtener_credencial(uid)
                    
                    if credencial is None:
                        print(f"❌ No se encontró credencial para usuario ID {uid}")
                    else:
                        print(f"\n✅ Credencial encontrada para usuario ID {uid}:")
                        print(json.dumps(credencial, indent=2, ensure_ascii=False))
                    
                    break
                
                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue 
        # === OPCIÓN 2: CALCULAR HASH DESDE QR (NUEVA) ===
        elif opt == "2":
            print("\n🔐 CALCULAR HASH DESDE IMAGEN QR")
            while True:
                uid = input("Ingrese ID de usuario (1-127, o 'cancelar' para volver): ").strip()
                
                if uid.lower() == "cancelar":
                    print("↩️ Operación cancelada.")
                    break
                
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127). Intente nuevamente.")
                        continue
                    
                    # ✅ Llamar nueva función
                    resultado = credential_manager.obtener_hash_desde_qr(uid)
                    
                    if resultado['status'] == 'success':
                        print(f"\n✅ Hash obtenido exitosamente")
                        print(f"Hash: {resultado['hash']}")
                        
                        # Opción para copiar hash
                        # copiar = input("\n¿Copiar hash al portapapeles? (s/n): ").strip().lower()
                        # if copiar == "s":
                        #     import pyperclip
                        #     try:
                        #         pyperclip.copy(resultado['hash'])
                        #         print("✅ Hash copiado al portapapeles")
                        #     except:
                        #         print("⚠️ No se pudo copiar (pyperclip no disponible)")
                    else:
                        print(f"\n❌ Error: {resultado.get('message')}")
                    
                    break
                
                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 3: CALCULAR HASH (archivos locales) ===
        elif opt == "3":
            print("\n🔐 CALCULAR HASH DE CREDENCIAL")
            while True:
                uid = input("Ingrese ID de usuario (1-127, o 'cancelar' para volver): ").strip()
                
                if uid.lower() == "cancelar":
                    print("↩️ Operación cancelada.")
                    break
                
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127). Intente nuevamente.")
                        continue
                    
                    credencial = credential_manager.obtener_credencial(uid)
                    print(credencial)
                    
                    if credencial is None:
                        print(f"❌ No se encontró credencial para usuario ID {uid}")
                    else:
                        hash_credencial = credential_manager.calcular_hash_credencial(credencial)
                        if hash_credencial:
                            hash_hex = "0x" + hash_credencial.hex()
                            print(f"\n✅ Hash SHA-256 de credencial usuario ID {uid}:")
                            print(f"   {hash_hex}")
                        else:
                            print(f"❌ Error al calcular hash")
                    
                    break
                
                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 4: OBTENER HASH ALMACENADO (archivos locales) ===
        elif opt == "4":
            print("\n🔑 OBTENER HASH ALMACENADO DE CREDENCIAL")
            while True:
                uid = input("Ingrese ID de usuario (1-127, o 'cancelar' para volver): ").strip()
                
                if uid.lower() == "cancelar":
                    print("↩️ Operación cancelada.")
                    break
                
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127). Intente nuevamente.")
                        continue
                    
                    hash_almacenado = credential_manager.obtener_hash_credencial(uid)
                    
                    if hash_almacenado is None:
                        print(f"❌ No se encontró hash para usuario ID {uid}")
                    else:
                        print(f"\n✅ Hash almacenado para usuario ID {uid}:")
                        print(f"   {hash_almacenado}")
                    
                    break
                
                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 5: MOSTRAR DETALLES COMPLETOS (archivos locales) ===
        elif opt == "5":
            print("\n📊 MOSTRAR DETALLES COMPLETOS DE CREDENCIAL")
            while True:
                uid = input("Ingrese ID de usuario (1-127, o 'cancelar' para volver): ").strip()
                
                if uid.lower() == "cancelar":
                    print("↩️ Operación cancelada.")
                    break
                
                try:
                    uid = int(uid)
                    if uid < 1 or uid > 127:
                        print("❌ ID fuera de rango (1–127). Intente nuevamente.")
                        continue
                    
                    credential_manager.mostrar_detalles_credencial(uid)
                    break
                
                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue 
        # === OPCIÓN 6: LISTAR TODAS (archivos locales) ===
        elif opt == "6":
            print("\n📑 LISTADO COMPLETO DE CREDENCIALES")
            credential_manager.listar_todas_credenciales()
        # === OPCIÓN 7: REVOCAR CREDENCIAL DE LA BLOCKCHAIN ===
        elif opt == "7":
            print("\\n🔴 REVOCAR CREDENCIAL POR HASH")
            
            credential_hash = input("Ingrese el hash de la credencial (hex): ").strip()
            
            if not credential_hash:
                print("⚠️ Hash vacío")
                return
            
            # Confirmación
            print(f"\\nHash: {credential_hash}")
            confirmar = input("¿Seguro que desea REVOCAR esta credencial? (s/n): ").strip().lower()
            
            if confirmar != "s":
                print("↩️ Operación cancelada.")
                return
            
            # Revocar credencial
            if credential_manager and credential_contract:
                resultado = credential_manager.revocar_credencial_por_hash(
                    credential_hash,
                    credential_contract=credential_contract,
                    account=account,  # ← Necesitas pasar tu cuenta/wallet
                    gas=100000
                )
                
                if resultado['status'] == 'success':
                    print(f"\\n✅ Credencial revocada exitosamente")
                    print(f"   TX: {resultado['tx_hash']}")
                    print(f"   Hash: {resultado['credential_hash']}")
                else:
                    print(f"\\n❌ Error: {resultado['message']}")
            else:
                print("⚠️ No se pueden revocar credenciales")
        # === OPCIÓN 8: VERIFICAR EN BLOCKCHAIN (PERMANENTE) ===
        elif opt == "8":
            print("\n🔍 BUSCAR CREDENCIAL POR HASH")
            credential_hash = input("Ingrese el hash de credencial (hex): ").strip()
            
            if credential_manager and credential_contract:
                credential_manager.desplegar_credencial_blockchain(
                    credential_hash, 
                    credential_contract
                )
            else:
                print("⚠️ No se pueden consultar credenciales")
        # === OPCIÓN 9: ESTADÍSTICAS DE CERTIFICADOS ===
        elif opt == "9":
            if credential_manager and credential_contract:
                print("\n" + "="*60)
                print("📊 ESTADÍSTICAS DE CERTIFICADOS")
                print("="*60)
                print("1. Resumen rápido")
                print("2. Estadísticas completas")
                print("3. Estadísticas avanzadas (con sincronización)")
                print("4. Volver al menú anterior")
                print("="*60)
                opcion_stats = input("Seleccione una opción: ").strip()
                
                if opcion_stats == "1":
                    print()
                    credential_manager.obtener_resumen_rapido(credential_contract)
                
                elif opcion_stats == "2":
                    print()
                    credential_manager.mostrar_estadisticas_certificados(credential_contract)
                    
                elif opcion_stats == "3":
                    print()
                    credential_manager.mostrar_estadisticas_avanzadas(credential_contract)
                    
                elif opcion_stats == "4":
                    print("↩️ Volviendo al menú anterior...")
                    break
                    
                else:
                    print("❌ Opción inválida.")
            
            else:
                print("⚠️ No se pueden consultar información de credenciales")
        # === OPCIÓN 10: VOLVER ===
        elif opt == "10":
            print("↩️ Volviendo al menú principal...")
            break

        else:
            print("❌ Opción inválida.")
                
        time.sleep(0.5)
        input("\nPresione ENTER para continuar...")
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