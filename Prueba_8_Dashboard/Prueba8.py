import json
import time
import threading
import requests
import os
import hashlib
import cv2

from datetime import datetime
from dotenv import load_dotenv
from eth_account import Account
from pyzbar.pyzbar import decode
from PIL import Image

import paho.mqtt.client as mqtt
from web3 import Web3

# Obtener el directorio del script actual
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Importar credenciales (opcionales)
try:
    from credential_manager import CredentialManager
    from issue_credential import CredentialIssuer
except Exception as e:
    print(f"⚠️  No se pudieron importar módulos de credenciales: {e}")
    CredentialManager = None
    CredentialIssuer = None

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
    abi_filename = os.getenv("ACCESSCONTROL_ABI_PATH", "AccessControl7.json")
    # Si el path es relativo (comienza con ./), convertir a relativo al script
    if abi_filename.startswith("./"):
        abi_filename = abi_filename[2:]
    abi_path = os.path.join(SCRIPT_DIR, abi_filename)
    
    with open(abi_path, 'r', encoding='utf-8') as f:
        contenido = json.load(f)
        # Soportar ambos formatos
        info = contenido if isinstance(contenido, list) else contenido["abi"]
    print(f"✅ ABI cargado: {abi_path}")
except Exception as e:
    print(f"❌ Error cargando ABI: {e}")
    exit(1)

# Cargar variables de configuración desde .env
caller = os.getenv("CALLER_ADDRESS")
private_key = os.getenv("PRIVATE_KEY")
contract_address = os.getenv("CONTRACT_ADDRESS")
account = Account.from_key(private_key)
account.web3 = w3  # Asociar cuenta con web3
VALIDITY_DAYS = int(os.getenv("VALIDITY_DAYS", "365"))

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
        # Resolver ruta del ABI desde .env; aceptar ruta relativa al directorio del script
        CREDENTIAL_ABI_PATH = os.getenv("CREDENTIAL_ABI_PATH", "Credential_Issuer.json")
        # Normalizar posible './' inicial
        if CREDENTIAL_ABI_PATH.startswith('./'):
            candidate = CREDENTIAL_ABI_PATH[2:]
        else:
            candidate = CREDENTIAL_ABI_PATH

        if os.path.isabs(candidate):
            abi_path = candidate
        else:
            abi_path = os.path.join(SCRIPT_DIR, candidate)

        # Cargar el archivo JSON del ABI
        with open(abi_path, 'r', encoding='utf-8') as f:
            abi_content = json.load(f)

        # Soportar ambos formatos (array directo o objeto con clave "abi")
        CREDENTIAL_ABI = abi_content if isinstance(abi_content, list) else abi_content["abi"]

        # Conectar al contrato de credenciales
        credential_contract = w3.eth.contract(
            address=Web3.to_checksum_address(CREDENTIAL_CONTRACT_ADDRESS),
            abi=CREDENTIAL_ABI
        )

        # Resolver carpeta de credenciales desde .env (relativa al script si aplica)
        cred_dir_env = os.getenv("CREDENTIALS_DIR", "./credentials")
        if cred_dir_env.startswith('./'):
            cred_candidate = cred_dir_env[2:]
        else:
            cred_candidate = cred_dir_env
        if os.path.isabs(cred_candidate):
            cred_dir = cred_candidate
        else:
            cred_dir = os.path.join(SCRIPT_DIR, cred_candidate)

        # Usar CredentialManager si está disponible
        if CredentialManager:
            credential_manager = CredentialManager(credentials_dir=cred_dir)
            print(f"✅ Contrato de Credenciales conectado (ABI: {abi_path})")
        else:
            print("⚠️ CredentialManager no disponible (credenciales deshabilitadas)")
            credential_contract = None
        
    except FileNotFoundError as e:
        # Mostrar la ruta que intentamos abrir para diagnóstico
        try:
            missing = abi_path
        except Exception:
            missing = CREDENTIAL_ABI_PATH
        print(f"⚠️ Error: No se encontró {missing}")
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
third_topic = "/resultado/cerradura"
DASHBOARD_TOPIC = os.getenv("MQTT_DASHBOARD_TOPIC", "/resultado/cerradura")

print(f"✅ MQTT configurado: {MQTT_BROKER}:{MQTT_PORT}")

client = mqtt.Client()

# Para sincronizar respuesta esperada del ESP32
last_event = {}
event_lock = threading.Lock()
event_cond = threading.Condition(lock=event_lock)

# Flag para evitar procesar comandos "enroll" múltiples veces
enrollment_in_progress = False
enrollment_lock = threading.Lock()

# Flag para evitar procesar comandos "delete" múltiples veces
deletion_in_progress = False
deletion_lock = threading.Lock()

# Timeout global en segundos para operaciones con ESP
ESP_TIMEOUT = int(os.getenv("ESP_TIMEOUT", "30"))

print(f"✅ Configuración cargada exitosamente")
print("=" * 60)

# ---------- Callbacks MQTT -----------
def on_connect(client, userdata, flags, rc):
    print("MQTT conectado con rc=", rc)
    # Subscribirse a ambos topics: respuestas del ESP y comandos del dashboard
    client.subscribe(TOPIC_FROM_ESP)
    client.subscribe(third_topic)
    client.subscribe(TOPIC_TO_ESP)
    print(f"✅ Subscrito a: {TOPIC_FROM_ESP} (respuestas ESP)")
    print(f"✅ Subscrito a: {TOPIC_TO_ESP} (comandos dashboard)")
    print(f"✅ Subscrito a: {third_topic} (comandos dashboard)")
    # Indicar al ESP32 que estamos listos (opcional)
    client.publish(TOPIC_TO_ESP, json.dumps({"cmd":"ping"}))

def on_message(client, userdata, msg):
    payload = msg.payload.decode()
    try:
        data = json.loads(payload)
    except:
        print("Mensaje MQTT no JSON recibido:", payload)
        return

    # ========================================================================
    # PROCESAR COMANDO "ENROLL" DESDE EL DASHBOARD (solo si viene del dashboard, no del ESP)
    # ========================================================================
    if data.get('cmd') == 'enroll':
        global enrollment_in_progress
        with enrollment_lock:
            # Verificar si el comando viene del dashboard (tiene los campos de usuario)
            # Los comandos internos que enviamos al ESP solo tienen {"cmd": "enroll", "id": N}
            has_user_data = 'nombre' in data or 'area' in data or 'puesto' in data
            
            if not has_user_data:
                # Es un comando que nosotros mismos enviamos al ESP, ignorar
                print(f"⏭️  Ignorando comando enroll interno (echo): {data}")
                return
            
            if enrollment_in_progress:
                print(f"⚠️  Enrolamiento ya en progreso, ignorando comando duplicado")
                return
            
            enrollment_in_progress = True
        
        print(f"\n📥 [DASHBOARD] Comando enroll recibido: {data}")
        nombre = data.get('nombre', '')
        area = data.get('area', '')
        puesto = data.get('puesto', '')
        user_id = data.get('id')
        con_credencial = data.get('con_credencial', False)
        
        print(f"   Nombre: {nombre}, Área: {area}, Puesto: {puesto}, ID: {user_id}, ConCredencial: {con_credencial}")
        
        try:
            user_id = int(user_id) if user_id else None
        except:
            print(f"❌ ID inválido: {user_id}")
            with enrollment_lock:
                enrollment_in_progress = False
            return
        
        # Ejecutar enroll_workflow en un thread separado para no bloquear MQTT
        def enroll_task():
            try:
                resultado = enroll_workflow(
                    nombre=nombre,
                    area=area,
                    puesto=puesto,
                    chosen_id=user_id,
                    tiene_credencial_previa=con_credencial
                )
                if resultado:
                    print(f"✅ [DASHBOARD] Enrolamiento exitoso para usuario {user_id}")
                else:
                    print(f"❌ [DASHBOARD] Enrolamiento falló para usuario {user_id}")
            except Exception as e:
                print(f"❌ [DASHBOARD] Error en enroll_workflow: {e}")
                import traceback
                traceback.print_exc()
            finally:
                with enrollment_lock:
                    global enrollment_in_progress
                    enrollment_in_progress = False
        
        enroll_thread = threading.Thread(target=enroll_task, daemon=True)
        enroll_thread.start()
        return

    # ========================================================================
    # PROCESAR COMANDO "DELETE" DESDE EL DASHBOARD
    # ========================================================================
    if data.get('cmd') == 'delete':
        global deletion_in_progress
        with deletion_lock:
            if deletion_in_progress:
                print(f"⚠️  Eliminación ya en progreso, ignorando comando duplicado")
                return
            
            deletion_in_progress = True
        
        user_id = data.get('id')
        
        print(f"\n📥 [DASHBOARD] Comando delete recibido para usuario ID: {user_id}")
        
        try:
            user_id = int(user_id)
        except:
            print(f"❌ ID inválido para delete: {user_id}")
            with deletion_lock:
                deletion_in_progress = False
            return
        
        # Ejecutar delete_workflow en un thread separado para no bloquear MQTT
        def delete_task():
            try:
                resultado = delete_workflow(
                    user_id=user_id,
                    credential_manager=credential_manager,
                    credential_contract=credential_contract
                )
                if resultado:
                    print(f"✅ [DASHBOARD] Eliminación exitosa para usuario {user_id}")
                else:
                    print(f"❌ [DASHBOARD] Eliminación falló para usuario {user_id}")
                    # Notificar al dashboard del error
                    try:
                        client.publish(DASHBOARD_TOPIC, json.dumps({
                            "event": "delete_result",
                            "status": "error",
                            "id": user_id,
                            "error": "Eliminación falló",
                            "timestamp": int(time.time())
                        }), qos=1)
                        print("📤 Error notificado al dashboard")
                    except Exception as e:
                        print(f"⚠️ Error publicando resultado al dashboard: {e}")
            except Exception as e:
                print(f"❌ [DASHBOARD] Error en delete_workflow: {e}")
                import traceback
                traceback.print_exc()
                # Notificar al dashboard del error
                try:
                    client.publish(DASHBOARD_TOPIC, json.dumps({
                        "event": "delete_result",
                        "status": "error",
                        "id": user_id,
                        "error": str(e),
                        "timestamp": int(time.time())
                    }), qos=1)
                except Exception as pub_err:
                    print(f"⚠️ Error publicando resultado al dashboard: {pub_err}")
            finally:
                with deletion_lock:
                    global deletion_in_progress
                    deletion_in_progress = False
        
        delete_thread = threading.Thread(target=delete_task, daemon=True)
        delete_thread.start()
        return

    # Guardar último evento y avisar a hilos que esperan (solo para eventos del ESP, no comandos del dashboard)
    with event_cond:
        last_event.clear()
        last_event.update(data)
        event_cond.notify_all()

client.on_connect = on_connect
client.on_message = on_message

# ---------- Registro de costos de transacciones -----------
class RegistroCostos:
    def __init__(self, archivo_registro="registro_costos_transacciones.json"):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        self.archivo_registro = os.path.join(script_dir, archivo_registro)
        self.costos = self._cargar_costos()
    
    def _cargar_costos(self):
        """Carga los costos desde el archivo JSON"""
        if os.path.exists(self.archivo_registro):
            try:
                with open(self.archivo_registro, 'r') as f:
                    return json.load(f)
            except:
                return {"transacciones": [], "resumen": {"total_eth": 0, "total_usd": 0, "total_mxn": 0}}
        return {"transacciones": [], "resumen": {"total_eth": 0, "total_usd": 0, "total_mxn": 0}}
    
    def _guardar_costos(self):
        """Guarda los costos en el archivo JSON"""
        with open(self.archivo_registro, 'w') as f:
            json.dump(self.costos, f, indent=2)
    
    def agregar_costo(self, tx_hash, costo_eth, costo_usd, costo_mxn, descripcion=""):
        """
        Agrega una nueva transacción al registro
        
        Args:
            tx_hash: Hash de la transacción
            costo_eth: Costo en ETH
            costo_usd: Costo en USD
            costo_mxn: Costo en MXN
            descripcion: Descripción opcional de la transacción
        """

        if hasattr(tx_hash, 'hex'):
            tx_hash_str = tx_hash.hex()
        else:
            tx_hash_str = str(tx_hash)

        registro = {
            "tx_hash": tx_hash_str,
            "timestamp": datetime.now().isoformat(),
            "costo_eth": float(costo_eth),
            "costo_usd": float(costo_usd),
            "costo_mxn": float(costo_mxn),
            "descripcion": descripcion
        }
        
        self.costos["transacciones"].append(registro)
        
        # Actualizar resumen
        self.costos["resumen"]["total_eth"] += float(costo_eth)
        self.costos["resumen"]["total_usd"] += float(costo_usd)
        self.costos["resumen"]["total_mxn"] += float(costo_mxn)
        self.costos["resumen"]["cantidad_transacciones"] = len(self.costos["transacciones"])
        
        self._guardar_costos()
    
    def obtener_resumen(self):
        """Retorna el resumen de costos"""
        return self.costos["resumen"]
    
    def mostrar_resumen(self):
        """Muestra un resumen formateado de los costos"""
        resumen = self.obtener_resumen()
        print("\n" + "="*70)
        print("📊 RESUMEN DE COSTOS DE TRANSACCIONES")
        print("="*70)
        print(f"Total de transacciones: {resumen.get('cantidad_transacciones', 0)}")
        print(f"Total ETH: {resumen['total_eth']:.18f} ⬨")
        print(f"Total USD: ${resumen['total_usd']:.10f}")
        print(f"Total MXN: ${resumen['total_mxn']:.10f}")
        print("="*70 + "\n")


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

def ejecutar_transaccion(funcion_contrato, gas_limit=300000, descripcion="Transacción", registro_costos=None):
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
            calcular_costo_transaccion(tx_hash, descripcion, registro_costos)
            return True, receipt
        else:
            print(f"❌ {descripcion} falló en la red blockchain.")
            return False, None
            
    except Exception as e:
        print(f"❌ Error en {descripcion}: {e}")
        return False, None

def calcular_costo_transaccion(tx_hash, descripcion="", registro_costos=None):
    """ 
    Calcula y muestra el costo de una transacción en ETH, USD y MXN, ademas de registrarlo localmente
    
    Args:
        tx_hash: Hash de la transacción
        descripcion: Descripción de la transacción (opcional)
        registro de costos: Instancia de RegistroCostos (se crea si no se proporciona)
    """
    try:
        # Crear Registro si no existe
        if registro_costos is None:
            registro_costos = RegistroCostos()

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
        
        # Resgitrar el costo aproximado
        registro_costos.agregar_costo(tx_hash, costo_eth, costo_usd, costo_mxn, descripcion)
        print("✅ Costo registrado localmente")
        
        return costo_eth, costo_usd, costo_mxn
    except Exception as e:
        print(f"❌ Error calculando costo de transacción: {e}")
        return None, None, None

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

def obtener_detalles_por_usuario(todos_eventos, usuarios_activos):
    """
    Muestra detalles de accesos por usuario, incluyendo accesos denegados.
    """
    # Agrupar eventos por user_id
    eventos_por_usuario = {}
    
    for evento in todos_eventos:
        user_id = evento['user_id']
        if user_id not in eventos_por_usuario:
            eventos_por_usuario[user_id] = {
                'nombre': evento['nombre'],
                'eventos_exitosos': [],
                'eventos_denegados': []
            }
        
        if evento.get('es_denegado'):
            eventos_por_usuario[user_id]['eventos_denegados'].append(evento)
        else:
            eventos_por_usuario[user_id]['eventos_exitosos'].append(evento)
    
    # Mostrar detalles
    print("\n" + "="*80)
    print("DETALLES DE ACCESOS POR USUARIO")
    print("="*80)
    
    for user_id in sorted(eventos_por_usuario.keys()):
        datos_usuario = eventos_por_usuario[user_id]
        nombre = datos_usuario['nombre']
        
        # Verificar estado del usuario
        if user_id in usuarios_activos and usuarios_activos[user_id]['nombre'] == nombre:
            estado = "✅ Activo"
        else:
            estado = "❌ Eliminado"
        
        print(f"\nUsuario: {nombre} (ID: {user_id}) | Estado: {estado}")
        
        # Contar credenciales válidas
        credenciales_validas = sum(1 for e in datos_usuario['eventos_exitosos'] if e['credencial_valida'])
        credenciales_invalidas = sum(1 for e in datos_usuario['eventos_exitosos'] if not e['credencial_valida'])
        accesos_denegados = len(datos_usuario['eventos_denegados'])
        
        print(f"  ├─ Credencial válida: {credenciales_validas} ✅")
        print(f"  ├─ Credencial inválida: {credenciales_invalidas} ❌")
        print(f"  ├─ Accesos denegados: {accesos_denegados} 🔒")
        print(f"  └─ Total: {len(datos_usuario['eventos_exitosos']) + accesos_denegados}")

def obtener_historial_por_user_id(user_id):
    """
    Obtiene el historial completo de accesos para un ID de usuario específico.
    Agrupa eventos por nombre de usuario (puede haber múltiples usuarios con el mismo ID).
    Muestra estado de cada usuario (Activo/Eliminado).
    
    Args:
        user_id: ID numérico del usuario
    
    Returns:
        dict: Datos del historial del usuario
    """
    try:
        # Obtener usuario actual con ese ID (si existe)
        usuario_actual = None
        if contract.functions.usuarioExiste(user_id).call():
            usuario_actual = contract.functions.obtenerUsuario(user_id).call()
        
        # Obtener eventos exitosos
        total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
        eventos_usuario = []
        
        for i in range(total_eventos):
            evento = contract.functions.obtenerEventoAcceso(i).call()
            if evento[0] == user_id:
                eventos_usuario.append({
                    'indice': i,
                    'user_id': evento[0],
                    'nombre': evento[1],
                    'timestamp_apertura': evento[2],
                    'timestamp_cierre': evento[3],
                    'tiempo_abierto': evento[4],
                    'credencial_valida': evento[5],
                    'es_denegado': False
                })
        
        # Obtener eventos denegados
        eventos_denegados = []
        total_denegados = contract.functions.obtenerTotalAccesosDenegados().call()
        
        for i in range(total_denegados):
            acceso_den = contract.functions.obtenerAccesoDenegado(i).call()
            if acceso_den[0] == user_id:
                eventos_denegados.append({
                    'indice': i,
                    'user_id': acceso_den[0],
                    'nombre': acceso_den[1],
                    'timestamp': acceso_den[2],
                    'razon': acceso_den[3],
                    'es_denegado': True
                })
        
        todos_eventos = eventos_usuario + eventos_denegados
        
        if not todos_eventos:
            print(f"\n❌ No hay historial de acceso para el ID {user_id}")
            return {}
        
        # Agrupar eventos por nombre
        eventos_por_nombre = {}
        for evento in todos_eventos:
            nombre = evento['nombre']
            if nombre not in eventos_por_nombre:
                eventos_por_nombre[nombre] = []
            eventos_por_nombre[nombre].append(evento)
        
        # Obtener lista de usuarios activos con sus nombres
        usuarios_activos = {}
        try:
            fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
            for fingerprint in fingerprintsList:
                usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                if usuario[0] == user_id:
                    usuarios_activos[usuario[2]] = True
        except Exception:
            pass
        
        # Mostrar resultados
        print("\n" + "="*160)
        print(f"HISTORIAL DE ACCESO - ID: {user_id}")
        print("="*160)
        
        # Mostrar información del usuario actual
        if usuario_actual:
            nombre_actual = usuario_actual[2]
            print(f"Usuario actual asignado al ID: {nombre_actual.upper()} ✅ Activo\n")
        else:
            print(f"⚠️  Este ID ya no tiene un usuario asignado actualmente\n")
        
        # Procesar cada nombre/usuario que usó este ID
        for nombre_idx, (nombre, eventos) in enumerate(sorted(eventos_por_nombre.items()), 1):
            estado = "✅ Activo" if nombre in usuarios_activos else "❌ Eliminado"
            
            print(f"\n{'─'*160}")
            print(f"Usuario {nombre_idx}: {nombre.upper()} | {estado}")
            print(f"{'─'*160}")
            print(f"{'#':<4} {'Tipo':<15} {'Apertura':<20} {'Cierre':<20} {'Tiempo':<15} {'Credencial':<15} {'Detalle':<20}")
            print("-"*160)
            
            for i, evento in enumerate(eventos, 1):
                if evento.get('es_denegado'):
                    timestamp_str = datetime.fromtimestamp(evento['timestamp']).strftime('%Y-%m-%d %H:%M:%S')
                    razon = evento['razon'][:20] if evento['razon'] else 'N/A'
                    print(f"{i:<4} {'🔒 DENEGADO':<15} {timestamp_str:<20} {'-':<20} {'-':<15} {'-':<15} {razon:<20}")
                else:
                    fecha_apertura = datetime.fromtimestamp(evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')
                    fecha_cierre = datetime.fromtimestamp(evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')
                    tiempo_abierto_str = f"{evento['tiempo_abierto']//60}m {evento['tiempo_abierto']%60}s"
                    credencial_str = "✅ Válida" if evento['credencial_valida'] else "❌ Inválida"
                    print(f"{i:<4} {'✅ EXITOSO':<15} {fecha_apertura:<20} {fecha_cierre:<20} {tiempo_abierto_str:<15} {credencial_str:<15} {'-':<20}")
            
            # ===== ESTADÍSTICAS POR USUARIO =====
            print(f"\n📊 Estadísticas para {nombre}:")
            
            eventos_exitosos = [e for e in eventos if not e.get('es_denegado')]
            eventos_denegados_user = [e for e in eventos if e.get('es_denegado')]
            
            accesos_validos = sum(1 for e in eventos_exitosos if e['credencial_valida'])
            accesos_invalidos = len(eventos_exitosos) - accesos_validos
            
            print(f"  ├─ Total de accesos: {len(eventos)} 📋")
            print(f"  ├─ Accesos exitosos: {len(eventos_exitosos)} ✅")
            print(f"  ├─ Accesos denegados: {len(eventos_denegados_user)} 🔒")
            print(f"  └─ Credencial válida: {accesos_validos} ✅ | Inválida: {accesos_invalidos} ❌")
            
            # Estadísticas de tiempo
            if eventos_exitosos:
                tiempo_total = sum(e['tiempo_abierto'] for e in eventos_exitosos)
                tiempo_promedio = tiempo_total // len(eventos_exitosos)
                tiempo_minimo = min(e['tiempo_abierto'] for e in eventos_exitosos)
                tiempo_maximo = max(e['tiempo_abierto'] for e in eventos_exitosos)
                
                print(f"\n  ⏱️  Estadísticas de tiempo:")
                print(f"    ├─ Total acumulado: {tiempo_total//3600}h {(tiempo_total%3600)//60}m {tiempo_total%60}s")
                print(f"    ├─ Promedio: {tiempo_promedio//60}m {tiempo_promedio%60}s")
                print(f"    ├─ Mínimo: {tiempo_minimo//60}m {tiempo_minimo%60}s")
                print(f"    └─ Máximo: {tiempo_maximo//60}m {tiempo_maximo%60}s")
            
            # Razones de denegación
            if len(eventos_denegados_user) > 0:
                print(f"\n  ⚠️  Razones de denegación:")
                razones = {}
                for e in eventos_denegados_user:
                    razon = e['razon']
                    razones[razon] = razones.get(razon, 0) + 1
                
                for razon, cantidad in sorted(razones.items(), key=lambda x: x[1], reverse=True):
                    print(f"    • {razon:<50} : {cantidad} ocasión(es)")
            
            # Línea de tiempo
            if eventos_exitosos:
                primer_evento = min(eventos_exitosos, key=lambda x: x['timestamp_apertura'])
                ultimo_evento = max(eventos_exitosos, key=lambda x: x['timestamp_cierre'])
                tiempo_rango = ultimo_evento['timestamp_cierre'] - primer_evento['timestamp_apertura']
                
                print(f"\n  📅 Línea de tiempo:")
                print(f"    ├─ Primer acceso: {datetime.fromtimestamp(primer_evento['timestamp_apertura']).strftime('%Y-%m-%d %H:%M:%S')}")
                print(f"    └─ Último acceso: {datetime.fromtimestamp(ultimo_evento['timestamp_cierre']).strftime('%Y-%m-%d %H:%M:%S')}")
                
                if tiempo_rango > 0:
                    dias = tiempo_rango // 86400
                    horas = (tiempo_rango % 86400) // 3600
                    minutos = (tiempo_rango % 3600) // 60
                    print(f"    Rango: {dias} días, {horas} horas, {minutos} minutos")
        
        print("\n" + "="*160 + "\n")
        
        return {
            'user_id': user_id,
            'eventos_por_nombre': eventos_por_nombre,
            'todos_eventos': todos_eventos
        }
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial por ID: {e}")
        return {}

def obtener_historial_por_nombre(nombre_busqueda):
    """
    Obtiene el historial completo de accesos para un usuario específico por su nombre.
    Permite búsqueda parcial (insensible a mayúsculas/minúsculas).
    Incluye usuarios que ya no existen.
    
    Args:
        nombre_busqueda: Nombre o parte del nombre del usuario
    
    Returns:
        dict: Datos del historial del usuario
    """
    try:
        nombre_busqueda = nombre_busqueda.strip().lower()
        
        if not nombre_busqueda:
            print("❌ Debe ingresar un nombre para buscar")
            return {}
        
        user_id_encontrado = None
        nombre_encontrado = None
        usuario_existe = False
        
        # Primero buscar entre usuarios activos
        try:
            fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
            for fingerprint in fingerprintsList:
                usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                nombre_usuario = usuario[2].lower()
                
                if nombre_busqueda in nombre_usuario or nombre_usuario == nombre_busqueda:
                    user_id_encontrado = usuario[0]
                    nombre_encontrado = usuario[2]
                    usuario_existe = True
                    break
        except Exception:
            pass
        
        # Si no encontró en activos, buscar en historial
        if not user_id_encontrado:
            total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
            for i in range(total_eventos):
                evento = contract.functions.obtenerEventoAcceso(i).call()
                nombre_evento = evento[1].lower()
                
                if nombre_busqueda in nombre_evento or nombre_evento == nombre_busqueda:
                    user_id_encontrado = evento[0]
                    nombre_encontrado = evento[1]
                    break
        
        # Si aún no encontró, buscar en denegados
        if not user_id_encontrado:
            total_denegados = contract.functions.obtenerTotalAccesosDenegados().call()
            for i in range(total_denegados):
                acceso_den = contract.functions.obtenerAccesoDenegado(i).call()
                nombre_denegado = acceso_den[1].lower()
                
                if nombre_busqueda in nombre_denegado or nombre_denegado == nombre_busqueda:
                    user_id_encontrado = acceso_den[0]
                    nombre_encontrado = acceso_den[1]
                    break
        
        if not user_id_encontrado:
            print(f"\n❌ No se encontró usuario con el nombre '{nombre_busqueda}'")
            return {}
        
        # Usar la función anterior para obtener el historial
        return obtener_historial_por_user_id(user_id_encontrado)
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial por nombre: {e}")
        return {}
    """
    Obtiene el historial completo de accesos para un usuario específico por su nombre.
    Permite búsqueda parcial (insensible a mayúsculas/minúsculas).
    Incluye usuarios que ya no existen.
    
    Args:
        nombre_busqueda: Nombre o parte del nombre del usuario
    
    Returns:
        dict: Datos del historial del usuario
    """
    try:
        nombre_busqueda = nombre_busqueda.strip().lower()
        
        if not nombre_busqueda:
            print("❌ Debe ingresar un nombre para buscar")
            return {}
        
        user_id_encontrado = None
        nombre_encontrado = None
        usuario_existe = False
        
        # Primero buscar entre usuarios activos
        try:
            fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
            for fingerprint in fingerprintsList:
                usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                nombre_usuario = usuario[2].lower()
                
                if nombre_busqueda in nombre_usuario or nombre_usuario == nombre_busqueda:
                    user_id_encontrado = usuario[0]
                    nombre_encontrado = usuario[2]
                    usuario_existe = True
                    break
        except Exception:
            pass
        
        # Si no encontró en activos, buscar en historial
        if not user_id_encontrado:
            total_eventos = contract.functions.obtenerTotalEventosAcceso().call()
            for i in range(total_eventos):
                evento = contract.functions.obtenerEventoAcceso(i).call()
                nombre_evento = evento[1].lower()
                
                if nombre_busqueda in nombre_evento or nombre_evento == nombre_busqueda:
                    user_id_encontrado = evento[0]
                    nombre_encontrado = evento[1]
                    break
        
        # Si aún no encontró, buscar en denegados
        if not user_id_encontrado:
            total_denegados = contract.functions.obtenerTotalAccesosDenegados().call()
            for i in range(total_denegados):
                acceso_den = contract.functions.obtenerAccesoDenegado(i).call()
                nombre_denegado = acceso_den[1].lower()
                
                if nombre_busqueda in nombre_denegado or nombre_denegado == nombre_busqueda:
                    user_id_encontrado = acceso_den[0]
                    nombre_encontrado = acceso_den[1]
                    break
        
        if not user_id_encontrado:
            print(f"\n❌ No se encontró usuario con el nombre '{nombre_busqueda}'")
            return {}
        
        # Usar la función anterior para obtener el historial
        return obtener_historial_por_user_id(user_id_encontrado)
        
    except Exception as e:
        print(f"\n❌ Error al obtener historial por nombre: {e}")
        return {}

def obtener_historial_completo():
    """
    Obtiene el historial completo de TODOS los accesos de todos los usuarios.
    Estructura simplificada: EventoAcceso con credencialValida.
    CON REINTENTOS para evitar error 429 de Infura.
    """
    def retry_call(func, max_retries=15, initial_delay=0.5):
        """Ejecuta una llamada con reintentos y backoff exponencial"""
        delay = initial_delay
        for attempt in range(max_retries):
            try:
                return func()
            except Exception as e:
                if "429" in str(e) or "Too Many Requests" in str(e):
                    if attempt < max_retries - 1:
                        time.sleep(delay)
                        delay *= 1.5
                        continue
                raise e
    
    try:
        todos_eventos = []
        
        # ===== OBTENER EVENTOS DE ACCESO =====
        total_eventos_acceso = retry_call(lambda: contract.functions.obtenerTotalEventosAcceso().call())
        total_eventos_denegados = retry_call(lambda: contract.functions.obtenerTotalAccesosDenegados().call())
        total_eventos = total_eventos_acceso + total_eventos_denegados
        
        if total_eventos == 0:
            print("\n❌ No hay historial de accesos registrado")
            return []
        
        print(f"\n📊 Recuperando {total_eventos} eventos del historial...")
        
        for i in range(total_eventos_acceso):
            try:
                evento = retry_call(lambda idx=i: contract.functions.obtenerEventoAcceso(idx).call())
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
            total_denegados = retry_call(lambda: contract.functions.obtenerTotalAccesosDenegados().call())
            
            for i in range(total_denegados):
                try:
                    acceso_den = retry_call(lambda idx=i: contract.functions.obtenerAccesoDenegado(idx).call())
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
        
        # ===== VERIFICAR ESTADO DE USUARIOS (NOMBRE ACTUAL) =====
        print(f"\n🔍 Verificando estado de usuarios...")
        usuarios_activos = {}  # user_id -> {'nombre': nombre_actual, 'existe': True}
        
        try:
            fingerprintsList = retry_call(lambda: contract.functions.obtenerTodosLosFingerpints().call())
            for fingerprint in fingerprintsList:
                try:
                    usuario = retry_call(lambda fp=fingerprint: contract.functions.obtenerUsuarioPorFingerprint(fp).call())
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
            
            # ✅ CORREGIDO: Comparar NOMBRE + verificar que user_id existe con ese nombre
            if user_id in usuarios_activos and usuarios_activos[user_id]['nombre'] == evento['nombre']:
                estado_usuario = "✅ Activo"
            else:
                estado_usuario = "❌ Eliminado"
            
            print(f"{idx:<4} {nombre:<20} {user_id:<5} {apertura_str:<20} {cierre_str:<20} {tiempo_str:<15} {credencial_str:<15} {estado_usuario:<15}")
        
        # ✅ CORREGIDO: Eventos DENEGADOS en la tabla
        contador = len([e for e in todos_eventos if not e.get('es_denegado')]) + 1
        for evento in todos_eventos:
            if not evento.get('es_denegado'):
                continue
            
            nombre = evento['nombre'][:19] if evento['nombre'] else 'N/A'
            user_id = evento['user_id']
            timestamp_str = datetime.fromtimestamp(evento['timestamp']).strftime('%Y-%m-%d %H:%M:%S')
            razon = evento['razon'][:15] if evento['razon'] else 'N/A'
            
            # ✅ CORREGIDO: Comparar NOMBRE + verificar estado
            if user_id in usuarios_activos and usuarios_activos[user_id]['nombre'] == evento['nombre']:
                estado_usuario = "✅ Activo"
            else:
                estado_usuario = "❌ Eliminado"
            
            # Para denegados: mostrar timestamp en apertura, razon en cierre
            print(f"{contador:<4} {nombre:<20} {user_id:<5} {timestamp_str:<20} {razon:<20} {'N/A':<15} {'🔒 DENEGADO':<15} {estado_usuario:<15}")
            contador += 1
        
        print("="*170)
        
        # ===== ESTADÍSTICAS =====
        print(f"\n📊 ESTADÍSTICAS GENERALES:")
        print("-"*170)
        eventos_acceso = [e for e in todos_eventos if not e.get('es_denegado')]
        eventos_denegado = [e for e in todos_eventos if e.get('es_denegado')]
        total_denegados = len(eventos_denegado)
        
        print(f"Total de accesos exitosos: {len(eventos_acceso)} ✅")
        print(f"Total de accesos denegados: {total_denegados} 🔒")
        print(f"Total de eventos: {len(todos_eventos)} 📋")
        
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
        
        # ===== RETORNAR DATOS PARA DETALLES POR USUARIO =====
        return todos_eventos, usuarios_activos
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
    # Limpiar último evento antes de publicar para evitar recibir respuestas viejas
    with event_cond:
        last_event.clear()
    result = client.publish(TOPIC_TO_ESP, payload, qos=1)
    print(">> MQTT enviado a ESP:", payload)
    print(f"   Resultado: {result}")
    time.sleep(0.2)  # Pequeño delay para asegurar entrega

def wait_for_event(expected_event=None, timeout=ESP_TIMEOUT):
    """
    Espera a que llegue un mensaje JSON desde el ESP y lo devuelve.
    Si expected_event es una clave que debe existir en la respuesta (ej. 'event': 'enroll_result'),
    valida que coincida. Retorna dict o None si timeout.
    
    Args:
        expected_event: Nombre del evento esperado (ej. 'enroll_result', 'exo_en_posicion')
        timeout: Tiempo de espera en segundos, o None para espera indefinida
    """
    # Si timeout es None, esperar indefinidamente
    if timeout is None:
        with event_cond:
            while True:
                event_cond.wait()  # Espera sin timeout
                # llegó algo
                ev = dict(last_event)  # copia
                if not ev:
                    print(f"  (sin evento aún, continuando...)")
                    continue
                print(f"  📨 Evento recibido: {ev}")
                if expected_event:
                    if ev.get('event') == expected_event or ev.get('evento') == expected_event:
                        return ev
                    else:
                        # si no coincide, seguir esperando (podría venir otro mensaje)
                        continue
                else:
                    return ev
    
    # Si hay timeout, usar la lógica original
    else:
        deadline = time.time() + timeout
        with event_cond:
            while True:
                remaining = deadline - time.time()
                if remaining <= 0:
                    print(f"❌ Timeout esperando '{expected_event}'")
                    return None
                event_cond.wait(timeout=remaining)
                # llegó algo
                ev = dict(last_event)  # copia
                if not ev:
                    print(f"  (sin evento aún, continuando...)")
                    continue

                print(f"  📨 Evento recibido: {ev}")
                if expected_event:
                    # Soportar tanto 'event' como 'evento'
                    if ev.get('event') == expected_event or ev.get('evento') == expected_event:
                        return ev
                    else:
                        # si no coincide, seguir esperando (podría venir otro mensaje)
                        continue
                else:
                    return ev

# ---------- Flujos de alto nivel: enroll, verify, delete ----------
def enroll_workflow(nombre, area, puesto, chosen_id, tiene_credencial_previa=False):
    """
    FLUJO COMPLETO DE ENROLAMIENTO (MODIFICADO):
    - Si tiene_credencial_previa: Escanea QR → Obtiene nombre → Enrola huella → Registra en blockchain
    - Si no tiene: Enrola huella → Registra en blockchain → Crea credencial
    """
    
    print(f"\n🔍 Iniciando enrolamiento de huella ID={chosen_id}")
    print("="*60)
    
    # ========================================================================
    # PASO 1: SI TIENE CREDENCIAL PREVIA, ESCANEAR QR
    # ========================================================================
    
    if tiene_credencial_previa:
        print("\n1️⃣  ESCANEO DE CÓDIGO QR")
        print("-"*60)
        
        resultado_qr = leer_qr_desde_webcam()
        
        if resultado_qr['status'] != 'success':
            print(f"\n❌ No se pudo leer QR: {resultado_qr.get('message')}")
            return False
        
        if not resultado_qr['es_json']:
            print("❌ El QR no contiene datos JSON válidos")
            return False
        
        qr_data = resultado_qr['data']
        
        # Obtener nombre del QR
        nombre = qr_data.get('name', 'Usuario Desconocido')
        print(f"✅ QR leído exitosamente")
        print(f"   Nombre: {nombre}")
        print(f"   Tipo: {qr_data.get('type', 'N/A')}")
        
        # Verificar validez del QR
        if credential_contract:
            verificacion = verificar_qr_valido(qr_data, credential_contract)
            
            if not verificacion['valido']:
                print(f"\n❌ Credencial inválida: {verificacion['razon']}")
                return False
            
            print(f"✅ Credencial válida - Continuando con enrolamiento")
    
    # ========================================================================
    # PASO 2: ENROLAR HUELLA (ESP32)
    # ========================================================================
    
    paso_numero = "2️⃣" if tiene_credencial_previa else "1️⃣"
    print(f"\n{paso_numero}  ENROLAMIENTO DE HUELLA")
    print("-"*60)
    
    mqtt_publish_command({"cmd": "enroll", "id": chosen_id})
    ev = wait_for_event(expected_event="enroll_result", timeout=ESP_TIMEOUT)
    
    if ev is None:
        print("⏱️ Timeout: no se recibió respuesta del ESP")
        # 📤 Notificar al dashboard sobre el error
        try:
            client.publish(DASHBOARD_TOPIC, json.dumps({
                "event": "enroll_result",
                "status": "error",
                "id": chosen_id,
                "error": "Timeout: ESP no respondió",
                "timestamp": int(time.time())
            }), qos=1)
            print("📤 Error notificado al dashboard: Timeout del ESP")
        except Exception as e:
            print(f"⚠️ Error publicando resultado al dashboard: {e}")
        return False
    
    if ev.get("status") != "success":
        print("❌ Enrolamiento falló.")
        # 📤 Notificar al dashboard sobre el error
        try:
            client.publish(DASHBOARD_TOPIC, json.dumps({
                "event": "enroll_result",
                "status": "error",
                "id": chosen_id,
                "error": "Enrolamiento de huella falló",
                "timestamp": int(time.time())
            }), qos=1)
            print("📤 Error notificado al dashboard: Enrolamiento falló")
        except Exception as e:
            print(f"⚠️ Error publicando resultado al dashboard: {e}")
        return False
    
    fingerprint_id_str = str(ev.get("id"))
    print(f"✅ Huella enrolada exitosamente")
    print(f"   ID Huella: {fingerprint_id_str}")
    
    # Publicar progreso PASO 1 completado
    try:
        client.publish(TOPIC_TO_ESP, json.dumps({"enroll_step": 1}))
        print("📤 Dashboard: Paso 1 completado (huella capturada)")
    except Exception as e:
        print(f"⚠️ No se pudo enviar progreso MQTT paso 1: {e}")
    
    # ========================================================================
    # PASO 3: REGISTRAR EN BLOCKCHAIN
    # ========================================================================
    
    paso_numero = "3️⃣" if tiene_credencial_previa else "2️⃣"
    print(f"\n{paso_numero}  REGISTRANDO EN BLOCKCHAIN")
    print("-"*60)
    
    if not registrar_usuario(nombre, area, puesto, fingerprint_id_str, chosen_id):
        print("❌ Fallo en el registro blockchain")
        # 📤 Notificar al dashboard sobre el error
        try:
            client.publish(DASHBOARD_TOPIC, json.dumps({
                "event": "enroll_result",
                "status": "error",
                "id": chosen_id,
                "error": "Fallo en el registro blockchain",
                "timestamp": int(time.time())
            }), qos=1)
            print("📤 Error notificado al dashboard: Blockchain falló")
        except Exception as e:
            print(f"⚠️ Error publicando resultado al dashboard: {e}")
        return False
    
    print("✅ Usuario registrado en blockchain")

    # Notificar al dashboard que el usuario fue registrado en blockchain (parcial)
    try:
        client.publish(DASHBOARD_TOPIC, json.dumps({
            "event": "enroll_result",
            "status": "partial_success",
            "stage": "blockchain",
            "id": chosen_id,
            "nombre": nombre,
            "timestamp": int(time.time())
        }), qos=1)
        print("📤 Resultado parcial enviado al dashboard: HUella+Blockchain ✅ (pendiente credencial)")
    except Exception as e:
        print(f"⚠️ Error publicando resultado parcial al dashboard: {e}")
    
    # Publicar progreso PASO 2 completado
    try:
        client.publish(TOPIC_TO_ESP, json.dumps({"enroll_step": 2}))
        print("📤 Dashboard: Paso 2 completado (blockchain registrado)")
    except Exception as e:
        print(f"⚠️ No se pudo enviar progreso MQTT paso 2: {e}")
    
    # ========================================================================
    # PASO 4: GESTIONAR CREDENCIAL
    # ========================================================================
    
    paso_numero = "4️⃣" if tiene_credencial_previa else "3️⃣"
    print(f"\n{paso_numero}  GESTIÓN DE CREDENCIAL W3C")
    print("="*60)
    
    # ════════════════════════════════════════════════════════════════════════
    # CASO 1: TIENE CREDENCIAL PREVIA - GUARDAR DATOS DEL QR
    # ════════════════════════════════════════════════════════════════════════
    
    if tiene_credencial_previa:
        print("\n📱 PROCESANDO CREDENCIAL PREVIA")
        print("-"*60)
        
        try:
            if not credential_manager:
                print("⚠️  Credential manager no disponible")
                return True
            
            # ✅ Guardar QR como JSON W3C
            credential_manager._guardar_qr_como_json(
                user_id=chosen_id,
                qr_data=qr_data,
                name=nombre
            )
            
            # ✅ Guardar QR como PNG
            qr_png_path = credential_manager._guardar_qr_escanado_como_png(
                user_id=chosen_id,
                qr_data=qr_data
            )
            
            if qr_png_path:
                print(f"✅ QR PNG guardado: {qr_png_path}")
            
            print("\n" + "="*60)
            print("✅ ENROLAMIENTO COMPLETADO CON CREDENCIAL PREVIA")
            print("="*60)
            print(f"Usuario: {nombre} (ID: {chosen_id})")
            print(f"Credencial: Utiliza QR escanado ✅")
            print("="*60)
            
            # 📤 Notificar al dashboard del éxito
            try:
                client.publish(DASHBOARD_TOPIC, json.dumps({
                    "event": "enroll_result",
                    "status": "success",
                    "stage": "credential",
                    "id": chosen_id,
                    "nombre": nombre,
                    "tipo_credencial": "QR_PREVIO",
                    "timestamp": int(time.time())
                }), qos=1)
                print("📤 Resultado enviado al dashboard: ÉXITO ✅")
            except Exception as e:
                print(f"⚠️ Error publicando resultado al dashboard: {e}")
            
            return True
        
        except Exception as e:
            print(f"\n❌ Error procesando credencial: {e}")
            import traceback
            traceback.print_exc()
            return True
    
    # ════════════════════════════════════════════════════════════════════════
    # CASO 2: SIN CREDENCIAL PREVIA - CREAR CREDENCIAL NUEVA
    # ════════════════════════════════════════════════════════════════════════
    
    else:
        print("\n✨ GENERANDO CREDENCIAL NUEVA")
        print("-"*60)
        
        try:
            if not credential_manager or not credential_contract:
                print("⚠️  Credential manager no disponible")
                print("   (Usuario registrado correctamente, sin credencial)")
                # Inform dashboard that user exists but no credential was created
                try:
                    client.publish(DASHBOARD_TOPIC, json.dumps({
                        "event": "enroll_result",
                        "status": "partial_success",
                        "stage": "blockchain",
                        "id": chosen_id,
                        "nombre": nombre,
                        "timestamp": int(time.time())
                    }), qos=1)
                    print("📤 Resultado parcial enviado al dashboard: usuario creado sin credencial")
                except Exception as e:
                    print(f"⚠️ Error publicando resultado parcial al dashboard: {e}")
                return True
            
            resultado_cred = credential_manager.emitir_credencial_usuario(
                user_id=chosen_id,
                nombre=nombre,
                fingerprint_id=fingerprint_id_str,
                cert_type="EXOSKELETON_BASIC",
                validity_days=VALIDITY_DAYS
            )
            
            if resultado_cred['status'] == "success":   
                calcular_costo_transaccion(resultado_cred['tx_hash'], f"Emision de credencial - Usuario {chosen_id}")
                print("\n✅ Credencial emitida exitosamente")
                print(f"   TX Hash: {resultado_cred['tx_hash']}")
                print(f"   Credential Hash: {resultado_cred['credential_hash']}")
                print(f"   QR: {resultado_cred.get('qr_path', 'N/A')}")
                print(f"   Validez: {VALIDITY_DAYS} días")
                
                print("\n" + "="*60)
                print("✅ ENROLAMIENTO COMPLETADO")
                print("="*60)
                print(f"Usuario: {nombre} (ID: {chosen_id})")
                print(f"Credencial: Creada nuevamente ✨")
                print("="*60)
                
                # 📤 Notificar al dashboard del éxito
                try:
                    client.publish(DASHBOARD_TOPIC, json.dumps({
                        "event": "enroll_result",
                        "status": "success",
                        "stage": "credential",
                        "id": chosen_id,
                        "nombre": nombre,
                        "tipo_credencial": "NUEVA",
                        "credential_hash": resultado_cred['credential_hash'],
                        "timestamp": int(time.time())
                    }), qos=1)
                    print("📤 Resultado enviado al dashboard: ÉXITO ✅")
                except Exception as e:
                    print(f"⚠️ Error publicando resultado al dashboard: {e}")
                
                return True
            else:
                print(f"\n❌ Error: {resultado_cred.get('error')}")
                print("   (Usuario registrado correctamente)")
                # Usuario fue registrado en blockchain aunque la credencial falló: notificar parcial
                try:
                    client.publish(DASHBOARD_TOPIC, json.dumps({
                        "event": "enroll_result",
                        "status": "partial_success",
                        "stage": "blockchain",
                        "id": chosen_id,
                        "nombre": nombre,
                        "timestamp": int(time.time())
                    }), qos=1)
                    print("📤 Resultado parcial enviado al dashboard: usuario creado, credencial fallo")
                except Exception as e:
                    print(f"⚠️ Error publicando resultado parcial al dashboard: {e}")
                return True
        
        except Exception as e:
            print(f"\n❌ Error emitiendo credencial: {e}")
            import traceback
            traceback.print_exc()
            print("   (Usuario registrado correctamente)")
            return True
        
def verify_workflow():
    """
    Flujo de verificación mejorado con soporte para ambos tipos de usuarios:
    1. Usuarios con JSON local (creados en el sistema)
    2. Usuarios con QR escanado (con credencial previa)
    
    Intenta verificar en este orden:
    1. Verificar desde archivo JSON local
    2. Si falla, intenta desde QR (descomprimir y leer hash)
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
    tipo_credencial = None  # Para saber si fue JSON o QR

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
                # VERIFICAR CREDENCIAL W3C (Mejorara)
                # ========================================================
                credencial_valida = False
                credential_hash = None
                razon_denegacion = ""
                tipo_credencial = None

                if credential_manager and credential_contract:
                    try:
                        print("\n🔐 Verificando credencial W3C...\n")

                        # ════════════════════════════════════════════════════
                        # INTENTO 1: Verificar desde archivo JSON local
                        # ════════════════════════════════════════════════════
                        
                        print("  1️⃣  Intentando verificar desde JSON local...")
                        
                        credencial = credential_manager.obtener_credencial(user_id)

                        if credencial:
                            print("     ✅ JSON encontrado")
                            
                            # Calcular hash desde JSON
                            credential_hash = credential_manager.calcular_hash_credencial(credencial)
                            
                            try:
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

                                    print(f"     ✅ Credencial válida en blockchain")
                                    print(f"        Expira en {dias_restantes} días")
                                    print(f"        Tipo: {cert_info[4]}")
                                    
                                    tipo_credencial = "json"
                                
                                else:
                                    print("     ❌ Credencial no válida en blockchain")
                                    credencial_valida = False
                            
                            except Exception as e:
                                print(f"     ⚠️  Error verificando JSON: {e}")
                                credencial_valida = False
                        
                        else:
                            print("     ⚠️  JSON no encontrado")
                        
                        # ════════════════════════════════════════════════════
                        # INTENTO 2: Si JSON falló, intentar desde QR
                        # ════════════════════════════════════════════════════
                        
                        if not credencial_valida:
                            print("\n  2️⃣  Intentando verificar desde QR escanado...")
                            
                            # Obtener ruta del PNG del QR
                            qr_png_path = credential_manager._get_qr_path(user_id)
                            
                            if os.path.exists(qr_png_path):
                                print("     ✅ Imagen QR encontrada")
                                
                                try:
                                    
                                    # Leer y decodificar QR
                                    imagen = Image.open(qr_png_path)
                                    qr_codes = decode(imagen)
                                    
                                    if qr_codes:
                                        qr = qr_codes[0]
                                        qr_data_str = qr.data.decode('utf-8')
                                        
                                        print("     ✅ QR decodificado exitosamente")
                                        
                                        # Parsear JSON del QR
                                        try:
                                            qr_data = json.loads(qr_data_str)
                                            
                                            # Obtener hash del QR híbrido
                                            qr_hash_hex = qr_data.get('hash')
                                            
                                            if qr_hash_hex:
                                                print(f"     ✅ Hash extraído del QR: {qr_hash_hex[:20]}...")
                                                
                                                # Convertir hash hex a bytes32
                                                cred_hash_bytes = bytes.fromhex(qr_hash_hex[2:])
                                                
                                                # Verificar en blockchain
                                                credencial_valida = credential_contract.functions.verifyCertification(
                                                    cred_hash_bytes
                                                ).call()
                                                
                                                if credencial_valida:
                                                    # Obtener info
                                                    cert_info = credential_contract.functions.getCertification(
                                                        cred_hash_bytes
                                                    ).call()

                                                    dias_restantes = credential_contract.functions.getDaysUntilExpiration(
                                                        cred_hash_bytes
                                                    ).call()

                                                    print(f"     ✅ Credencial válida en blockchain")
                                                    print(f"        Expira en {dias_restantes} días")
                                                    print(f"        Tipo: {cert_info[4]}")
                                                    
                                                    credential_hash = cred_hash_bytes
                                                    tipo_credencial = "qr"
                                                
                                                else:
                                                    print("     ❌ Credencial no válida en blockchain")
                                                    credencial_valida = False
                                                    razon_denegacion = "Credencial no válida en blockchain (QR)"
                                            
                                            else:
                                                print("     ❌ Hash no encontrado en QR")
                                                razon_denegacion = "Hash no encontrado en QR"
                                        
                                        except json.JSONDecodeError:
                                            print("     ❌ QR no contiene JSON válido")
                                            razon_denegacion = "QR no contiene JSON válido"
                                    
                                    else:
                                        print("     ❌ No se pudo decodificar el QR")
                                        razon_denegacion = "No se pudo decodificar el QR"
                                
                                except Exception as e:
                                    print(f"     ❌ Error leyendo QR: {e}")
                                    razon_denegacion = f"Error leyendo QR: {str(e)}"
                            
                            else:
                                print("     ❌ Imagen QR no encontrada")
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
                print(f"Tipo de credencial: {'JSON local' if tipo_credencial == 'json' else 'QR escanado' if tipo_credencial == 'qr' else 'Desconocido'}")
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
                    "tipo_credencial": tipo_credencial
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

    time.sleep(10)
    # ===== ESPERANDO EVENTO PARA COMENZAR SEGUNDA VERIFICACION =====
    print("\n" + "="*80)
    print("ESPERANDO DEVOLUCIÓN DEL EXOESQUELETO")
    print("="*80)
    print("   Coloque el exoesqueleto para continuar con el cierre del candado.")
    print("   El sistema detectará de forma automatica cuando esté en su lugar.\n")

    exo_en_posicion = False

    while not exo_en_posicion:
        ev_exo = wait_for_event(expected_event="cierre_permitido", timeout=None)

        if ev_exo is None:
            # Esto solo ocurriría si hay un error en la comunicación
            print("⚠️ Error de comunicación, reintentando...")
            continue

        # Verificar que el evento sea válido
        # El ESP envía {"evento": "exo_en_posicion", ...}
        evento_tipo = ev_exo.get("evento")
        
        print(f"📩 Evento recibido: {evento_tipo}")  # Debug
        
        if evento_tipo == "cierre_permitido":
            exo_en_posicion = True
            print("\n✅ Exoesqueleto detectado en posición correcta")
            print("   Ahora puede proceder a cerrar el candado.\n")
        else:
            # Ignorar otros eventos y seguir esperando
            print(f"⚠️ Evento ignorado: {evento_tipo}")
            print("   Esperando 'exo_en_posicion'...\n")
            continue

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


                # Publicar solicitud para el cierre del candado
                print("\n 🔐 Solicitando cierre del candado al ESP...")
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

    # ==== FINALIZAR FLUJO DE VERIFICACIÓN ====
    print("\n Esperando confirmacion de cierre del candado...")

    cierre_completado = False
    while not cierre_completado:
        ev_cierre = wait_for_event(expected_event="cierre_terminado", timeout=ESP_TIMEOUT)
        if ev_cierre is None:
            print("⏱️ Timeout: no se recibió confirmación de cierre del ESP")
            continue

        evento_tipo = ev_cierre.get("evento")

        if evento_tipo == "cierre_terminado":
            cierre_completado = True
            print("\n✅ Cierre del candado confirmado")
        else:
            print(f"⚠️ Evento ignorado: {evento_tipo}")
            continue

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

    print("\n" + "="*80)
    print("El acceso fue registrado en blockchain.")
    print("="*80 + "\n")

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
        # Notificar al dashboard del error
        try:
            client.publish(DASHBOARD_TOPIC, json.dumps({
                "event": "delete_result",
                "status": "error",
                "id": user_id,
                "error": "ESP no confirmó eliminación de huella",
                "timestamp": int(time.time())
            }), qos=1)
        except Exception as e:
            print(f"⚠️ Error publicando resultado al dashboard: {e}")
        return False
    
    print(f"✅ ESP confirmó eliminación de huella ID {user_id}")
    
    # Publicar progreso PASO 1 completado
    try:
        client.publish(DASHBOARD_TOPIC, json.dumps({"delete_step": 1}), qos=1)
        print("📤 Dashboard: Paso 1 completado (huella eliminada del ESP)")
    except Exception as e:
        print(f"⚠️ No se pudo enviar progreso MQTT paso 1: {e}")

    # Paso 2: Eliminar usuario del blockchain (siempre se hace)
    print(f"\n1️⃣  Eliminando usuario del blockchain...")
    exito_blockchain = eliminar_usuario(user_id)
    
    if not exito_blockchain:
        print("❌ Error al eliminar usuario del blockchain. Abortando operación.")
        # Notificar al dashboard del error
        try:
            client.publish(DASHBOARD_TOPIC, json.dumps({
                "event": "delete_result",
                "status": "error",
                "id": user_id,
                "error": "Fallo en la eliminación del blockchain",
                "timestamp": int(time.time())
            }), qos=1)
        except Exception as e:
            print(f"⚠️ Error publicando resultado al dashboard: {e}")
        return False
    
    print("✅ Usuario eliminado del blockchain")
    
    # Publicar progreso PASO 2 completado
    try:
        client.publish(DASHBOARD_TOPIC, json.dumps({"delete_step": 2}), qos=1)
        print("📤 Dashboard: Paso 2 completado (blockchain eliminado)")
    except Exception as e:
        print(f"⚠️ No se pudo enviar progreso MQTT paso 2: {e}")
        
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
    
    # Publicar progreso PASO 3 completado
    try:
        client.publish(DASHBOARD_TOPIC, json.dumps({"delete_step": 3}), qos=1)
        print("📤 Dashboard: Paso 3 completado (archivos locales eliminados)")
    except Exception as e:
        print(f"⚠️ No se pudo enviar progreso MQTT paso 3: {e}")
        
    # Resumen de la operación
    print(f"\n{'='*80}")
    print("✅ ELIMINACIÓN COMPLETADA")
    print(f"{'='*80}")
    print(f"✓ Huella eliminada del ESP (ID {user_id})")
    print(f"✓ Usuario eliminado del blockchain")
    print(f"✓ Archivos locales eliminados (JSON, Metadata, QR)")
    print(f"ℹ️  Credencial W3C: Mantiene estado activo en blockchain")
    print(f"{'='*80}\n")
    
    # Notificar al dashboard del éxito
    try:
        client.publish(DASHBOARD_TOPIC, json.dumps({
            "event": "delete_result",
            "status": "success",
            "id": user_id,
            "timestamp": int(time.time())
        }), qos=1)
        print("📤 Resultado enviado al dashboard: ÉXITO ✅")
    except Exception as e:
        print(f"⚠️ Error publicando resultado al dashboard: {e}")
    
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
            print("="*60)
            
            # ========================================================================
            # PREGUNTA INICIAL: ¿YA TIENE CREDENCIAL?
            # ========================================================================
            
            tiene_credencial_previa = None
            while tiene_credencial_previa not in ["s", "n"]:
                print("\n¿El usuario ya tiene una credencial W3C?")
                tiene_credencial_previa = input("Ingrese 's' para sí o 'n' para no: ").strip().lower()
                
                if tiene_credencial_previa not in ["s", "n"]:
                    print("❌ Opción inválida. Intente nuevamente.")
                    continue
            # ========================================================================
            # CASO 1: USUARIO TIENE CREDENCIAL PREVIA
            # ========================================================================
            if tiene_credencial_previa == "s":
                print("\n📱 FLUJO CON CREDENCIAL PREVIA")
                print("-"*60)
                
                # Solo pedir área y puesto (el nombre viene del QR)
                area = input("Área: ").strip()
                puesto = input("Puesto: ").strip()
                
                if not all([area, puesto]):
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
                        
                        # ✅ Llamar a enroll_workflow con credencial previa
                        if enroll_workflow(
                            nombre=None,  # Sin nombre (viene del QR)
                            area=area,
                            puesto=puesto,
                            chosen_id=chosen_id,
                            tiene_credencial_previa=True
                        ):
                            print("\n✅ Enrolamiento completado exitosamente")
                        else:
                            print("\n❌ Enrolamiento falló")
                        
                        break
                    
                    except ValueError:
                        print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                        continue
            # ========================================================================
            # CASO 2: USUARIO SIN CREDENCIAL PREVIA (FLUJO NORMAL)
            # ========================================================================
            else:
                print("\n📝 FLUJO SIN CREDENCIAL (NORMAL)")
                print("-"*60)
                
                # Solicitar todos los datos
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
                        
                        # ✅ Llamar a enroll_workflow flujo normal
                        if enroll_workflow(
                            nombre=nombre,
                            area=area,
                            puesto=puesto,
                            chosen_id=chosen_id,
                            tiene_credencial_previa=False
                        ):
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
                        input("\nPresione ENTER para continuar...")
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
            input("\nPresione ENTER para continuar...")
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
                    input("\nPresione ENTER para continuar...")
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
                        input("\nPresione ENTER para continuar...")
                
                except Exception as e:
                    print(f"❌ Error al buscar historial: {e}")
                    reintentar = input("¿Desea intentar de nuevo? (s/n): ").strip().lower()
                    if reintentar != "s":
                        historial_encontrado = True
                    print()
        # === OPCIÓN 8: HISTORIAL COMPLETO===
        elif opt == "8":
            todos_eventos, usuarios_activos = obtener_historial_completo()
            obtener_detalles_por_usuario(todos_eventos, usuarios_activos)
            input("\nPresione ENTER para continuar...")  
        # === OPCIÓN 9: ESTADISTICAS GENERALES===
        elif opt == "9":
            obtener_estadisticas()
            input("\nPresione ENTER para continuar...")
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
        print("3. Obtener hash almacenado de credencial")
        print("4. Mostrar detalles completos de credencial")
        print("5. Listar todas las credenciales")
        print("6. Revocar credencial de un usuario")
        print("7. Verificar credencial en blockchain")
        print("8. Ver estadisticas de certificados")
        print("9. 🔒 Menu de usuarios y monitoreo de cerradura")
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
                    
                    # Llamar función para obtener el hash desde QR
                    resultado = credential_manager.obtener_hash_desde_qr(uid)
                    
                    if resultado['status'] == 'success':
                        print(f"\n✅ Hash obtenido exitosamente")
                        print(f"Hash: {resultado['hash']}")
                        
                        # Opción para copiar hash, pero no creo utilizarla ahora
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
        # === OPCIÓN 3: OBTENER HASH ALMACENADO ===
        elif opt == "3":
            print("\n🔑 OBTENER Y VALIDAR HASH ALMACENADO")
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
                    
                    print(f"\n📋 Obteniendo hash almacenado del usuario {uid}...")
                    hash_almacenado = credential_manager.obtener_hash_credencial(uid)
                    
                    if hash_almacenado is None:
                        print(f"❌ No se encontró hash almacenado para usuario ID {uid}")
                        print(f"\n🔍 Intentando obtener hash desde QR...")
                        hash_desde_qr = credential_manager.obtener_hash_desde_qr(uid)
                        
                        if hash_desde_qr:
                            print(f"✅ Hash obtenido desde QR: {hash_desde_qr['hash']}")
                        else:
                            print(f"❌ No se pudo obtener hash desde QR")
                    else:
                        print(f"\n✅ Hash almacenado para usuario ID {uid}:")
                        print(f"   {hash_almacenado}")
                        print(f"   Estado: ✅ Encontrado")
                    
                    break
                
                except ValueError:
                    print("⚠️ Entrada inválida. Debe ser un número entre 1 y 127.")
                    continue
        # === OPCIÓN 4: MOSTRAR DETALLES COMPLETOS (archivos locales) ===
        elif opt == "4":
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
        # === OPCIÓN 5: LISTAR TODAS (archivos locales) ===
        elif opt == "5":
            print("\n📑 LISTADO COMPLETO DE CREDENCIALES")
            credential_manager.listar_todas_credenciales()
        # === OPCIÓN 6: REVOCAR CREDENCIAL DE LA BLOCKCHAIN ===
        elif opt == "6":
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
                    calcular_costo_transaccion(resultado['tx_hash'], f"Revocacion de credencial - {resultado['credential_hash']}")
                    print(f"\\n✅ Credencial revocada exitosamente")
                    print(f"   TX: {resultado['tx_hash']}")
                    print(f"   Hash: {resultado['credential_hash']}")
                else:
                    print(f"\\n❌ Error: {resultado['message']}")
            else:
                print("⚠️ No se pueden revocar credenciales")
        # === OPCIÓN 7: VERIFICAR EN BLOCKCHAIN (PERMANENTE) ===
        elif opt == "7":
            print("\n🔍 BUSCAR CREDENCIAL POR HASH")
            credential_hash = input("Ingrese el hash de credencial (hex): ").strip()
            
            if credential_manager and credential_contract:
                credential_manager.desplegar_credencial_blockchain(
                    credential_hash, 
                    credential_contract
                )
            else:
                print("⚠️ No se pueden consultar credenciales")
        # === OPCIÓN 8: ESTADÍSTICAS DE CERTIFICADOS ===
        elif opt == "8":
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
        # === OPCIÓN 9: VOLVER ===
        elif opt == "9":
            print("↩️ Volviendo al menú principal...")
            break

        else:
            print("❌ Opción inválida.")
                
        time.sleep(0.5)
        input("\nPresione ENTER para continuar...")
        continue

def obtener_todos_los_usuarios():
    """
    Obtiene TODOS los usuarios registrados en la blockchain.
    Retorna una lista de diccionarios con datos de cada usuario.
    """
    try:
        usuarios = []
        fingerprintsList = contract.functions.obtenerTodosLosFingerpints().call()
        
        for fingerprint in fingerprintsList:
            try:
                usuario = contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                # usuario = (id, idFingerprint, nombre, area, puesto, fechaRegistro)
                parsed = {
                    'user_id': int(usuario[0]),  # Asegurar que sea int
                    'id': int(usuario[0]),  # También lo exponemos como 'id'
                    'idFingerprint': usuario[1].hex() if hasattr(usuario[1], 'hex') else str(usuario[1]),
                    'nombre': usuario[2],
                    'area': usuario[3],
                    'puesto': usuario[4],
                    'fechaRegistro': int(usuario[5])  # Asegurar que sea int
                }
                usuarios.append(parsed)
            except Exception as e:
                print(f"⚠️ Error procesando fingerprint: {e}")
                continue
        
        return usuarios
    except Exception as e:
        print(f"❌ Error obteniendo usuarios de blockchain: {e}")
        return []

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