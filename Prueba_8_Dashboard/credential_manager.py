"""
credential_manager.py
Gestor centralizado de credenciales W3C
Maneja emisión, verificación, almacenamiento y revocación
"""

import json
import os
import hashlib
import time
from datetime import datetime
from pathlib import Path
from web3 import Web3
from issue_credential import CredentialIssuer
import qrcode
from dotenv import load_dotenv

from pyzbar.pyzbar import decode
from PIL import Image

load_dotenv()
VALIDITY_DAYS = int(os.getenv("VALIDITY_DAYS"))
CREDENTIALS_DIR = os.getenv("CREDENTIALS_DIR")

class CredentialManager:
    """
    Gestor de credenciales para el sistema de acceso biométrico
    """
    
    def __init__(self, credentials_dir=None):
        """
        Inicializa el gestor
        
        Args:
            credentials_dir: Carpeta donde se guardan las credenciales
        """
        if credentials_dir is None:
            credentials_dir = CREDENTIALS_DIR
        self.credentials_dir = credentials_dir
        
        # Crear carpeta si no existe
        Path(self.credentials_dir).mkdir(exist_ok=True, parents=True)
        
        # Inicializar emisor (se crea al primer uso)
        try:
            self.issuer = CredentialIssuer()
        except Exception as e:
            print(f"⚠️ No se pudo inicializar emisor de credenciales: {e}")
    
    def emitir_credencial_usuario(self, user_id, nombre, fingerprint_id, cert_type="EXOSKELETON_BASIC", validity_days=None):
        """
        Emite una nueva credencial para un usuario
        
        Args:
            user_id: ID numérico del usuario
            nombre: Nombre completo del usuario
            fingerprint_id: ID de la huella digital (hash)
            cert_type: Tipo de certificación
            validity_days: Días de validez
        
        Returns:
            dict: {
                'status': 'success'|'error',
                'credential': credencial_firmada,
                'credential_hash': hash_en_hex,
                'tx_hash': hash_transaccion,
                'qr_path': ruta_qr,
                'json_path': ruta_json,
                'metadata_path': ruta_metadata
            }
        """
        try:
            if not self.issuer:
                raise Exception("Emisor no inicializado")
            
            print(f"\n📜 Emitiendo credencial para: {nombre} (ID: {user_id})")
            
            # 1. Crear credencial
            credential = self.issuer.create_credential(
                subject_name=nombre,
                fingerprint_id=fingerprint_id,
                cert_type=cert_type,
                validity_days=validity_days
            )
            
            # 2. Firmar credencial
            signed_credential = self.issuer.sign_credential(credential)
            
            # 3. Anclar en blockchain
            tx_hash = self.issuer.anchor_to_blockchain(signed_credential, validity_days)
            
            # 4. Calcular hash de la credencial
            cred_str = json.dumps(signed_credential, sort_keys=True, separators=(',', ':'))
            cred_hash = hashlib.sha256(cred_str.encode()).digest()
            cred_hash_hex = '0x' + cred_hash.hex()

            # 5. Guardar credencial localmente
            self._guardar_credencial_json(user_id, signed_credential)
            
            # 6. Guardar metadata
            metadata = {
                'credential_hash': cred_hash.hex(),
                'tx_hash': tx_hash,
                'cert_type': cert_type,
                'emitted_at': datetime.now().isoformat(),
                'fingerprint_id': fingerprint_id,
                'validity_days': validity_days
            }
            self._guardar_metadata(user_id, metadata)
            
            # 7. Generar QR Payload
            issuer_addres = "did:example:issuer#sistema"
            issuer_name = os.getenv("ISSUER_NAME", "Sistema de Capacitación")

            if hasattr(self.issuer, 'account') and hasattr(self.issuer.account, 'address'):
                issuer_addres = f"did:ethr:sepolia:{self.issuer.account.address}"


            compact_payload = {
                "hash": cred_hash_hex,
                "id": signed_credential["id"],
                "type": cert_type,
                "exp": signed_credential["expirationDate"],
                "sub": signed_credential["credentialSubject"]["id"],
                "name": nombre,
                "bio": fingerprint_id,
                "issuer": issuer_addres,
                "issuer_name": issuer_name
            }
            qr_data = json.dumps(compact_payload)
            
            qr_size = len(qr_data)
            print(f"   📊 Tamaño del payload: {qr_size} bytes")
            print(f"   {'✅' if qr_size < 2000 else '⚠️'} Óptimo para QR: {'Sí' if qr_size < 2000 else 'Considera reducir'}")
            
            # 8. Generar y guardar QR
            qr_path = self._generar_qr(user_id, qr_data)
            
            # 9. Agregar ruta del QR a metadata
            metadata['qr_path'] = qr_path
            metadata['qr_payload'] = compact_payload
            self._guardar_metadata(user_id, metadata)
            
            print("✅ Credencial emitida exitosamente")
            print(f"   📄 JSON: {self._get_json_path(user_id)}")
            print(f"   📋 Metadata: {self._get_metadata_path(user_id)}")
            print(f"   📱 QR: {qr_path}")
            
            return {
                'status': 'success',
                'credential': signed_credential,
                'credential_hash': '0x' + cred_hash.hex(),
                'tx_hash': tx_hash,
                'json_path': self._get_json_path(user_id),
                'metadata_path': self._get_metadata_path(user_id),
                'qr_path': qr_path
            }
            
        except Exception as e:
            print(f"❌ Error emitiendo credencial: {e}")
            return {
                'status': 'error',
                'error': str(e)
            }
    
    def obtener_credencial(self, user_id):
        """
        Obtiene la credencial de un usuario
        
        Args:
            user_id: ID del usuario
        
        Returns:
            dict: Credencial o None
        """
        try:
            json_path = self._get_json_path(user_id)
            
            if not os.path.exists(json_path):
                return None
            
            with open(json_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        
        except Exception as e:
            print(f"⚠️ Error al obtener credencial: {e}")
            return None
    
    def obtener_metadata_credencial(self, user_id):
        """
        Obtiene metadata de la credencial
        
        Args:
            user_id: ID del usuario
        
        Returns:
            dict: Metadata o None
        """
        try:
            metadata_path = self._get_metadata_path(user_id)
            
            if not os.path.exists(metadata_path):
                return None
            
            with open(metadata_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        
        except Exception as e:
            print(f"⚠️ Error al obtener metadata: {e}")
            return None
    
    def validar_hash(self, user_id, hash_a_validar):
        """
        Valida si un hash es correcto comparándolo con el hash almacenado.
        
        Args:
            user_id: ID del usuario
            hash_a_validar: Hash a validar (puede ser bytes o hex string)
        
        Returns:
            bool: True si el hash es válido, False en caso contrario
        """
        try:
            # Convertir a formato hex si es bytes
            if isinstance(hash_a_validar, bytes):
                hash_validar_hex = "0x" + hash_a_validar.hex()
            else:
                hash_validar_hex = hash_a_validar
            
            # Obtener hash almacenado
            hash_almacenado = self.obtener_hash_credencial(user_id)
            
            if hash_almacenado is None:
                print(f"⚠️ No se encontró hash almacenado para validar")
                return False
            
            # Comparar
            son_iguales = hash_validar_hex.lower() == hash_almacenado.lower()
            
            if son_iguales:
                print(f"✅ Hash válido - Coincide con el almacenado")
            else:
                print(f"❌ Hash inválido - No coincide con ningun hash almacenado")
            return son_iguales
        
        except Exception as e:
            print(f"⚠️ Error validando hash: {e}")
            return False

    def calcular_hash_credencial(self, credencial):
        """
        Calcula el hash SHA-256 de una credencial
        
        Args:
            credencial: Diccionario de credencial
        
        Returns:
            bytes: Hash de 32 bytes
        """
        try:
            cred_str = json.dumps(credencial, sort_keys=True, separators=(',', ':'))
            return hashlib.sha256(cred_str.encode()).digest()
        except Exception as e:
            print(f"❌ Error calculando hash: {e}")
            return None
    
    def obtener_hash_credencial(self, user_id):
        """
        Obtiene el hash de credencial de un usuario desde metadata
        
        Args:
            user_id: ID del usuario
        
        Returns:
            str: Hash en formato hex o None
        """
        try:
            metadata = self.obtener_metadata_credencial(user_id)
            if metadata:
                return metadata.get('credential_hash')
            return None
        except Exception as e:
            print(f"⚠️ Error obteniendo hash: {e}")
            return None
    
    def obtener_hash_desde_qr(self, user_id):
        """
        Lee la imagen QR de un usuario, extrae el hash y datos de la credencial.
        El QR contiene el hash SHA-256 precalculado + datos de la credencial.
        
        Args:
            user_id: ID del usuario
        
        Returns:
            dict: {
                'status': 'success'|'error',
                'hash': hash_hex del QR,
                'datos_qr': dict con todos los campos de la credencial,
                'datos_extraidos': dict con campos clave organizados,
                'mensaje': str
            }
        """
        try:            
            # ════════════════════════════════════════════════════════════════════
            # PASO 1: Verificar que existe la imagen QR
            # ════════════════════════════════════════════════════════════════════
            
            qr_path = self._get_qr_path(user_id)
            
            if not os.path.exists(qr_path):
                print(f"❌ No se encontró imagen QR para usuario {user_id}")
                print(f"   Ruta esperada: {qr_path}")
                return {
                    'status': 'error',
                    'message': f'QR image not found for user {user_id}',
                    'hash': None,
                    'datos_qr': None,
                    'datos_extraidos': None
                }            
            # ════════════════════════════════════════════════════════════════════
            # PASO 2: Leer y decodificar la imagen QR
            # ════════════════════════════════════════════════════════════════════                        
            imagen = Image.open(qr_path)
            qr_codes = decode(imagen)
            
            if not qr_codes:
                print(f"❌ No se pudo decodificar el código QR")
                return {
                    'status': 'error',
                    'message': 'Could not decode QR image',
                    'hash': None,
                    'datos_qr': None,
                    'datos_extraidos': None
                }
            
            qr = qr_codes[0]
            qr_data_str = qr.data.decode('utf-8')            
            # ════════════════════════════════════════════════════════════════════
            # PASO 3: Parsear datos como JSON
            # ════════════════════════════════════════════════════════════════════
            
            try:
                qr_data = json.loads(qr_data_str)
            except json.JSONDecodeError as e:
                print(f"❌ Error al parsear JSON del QR: {e}")
                return {
                    'status': 'error',
                    'message': 'Could not parse QR data as JSON',
                    'hash': None,
                    'datos_qr': None,
                    'datos_extraidos': None
                }
            
            # ════════════════════════════════════════════════════════════════════
            # PASO 4: Extraer el hash y validar campos
            # ════════════════════════════════════════════════════════════════════
            
            print("🔐 Extrayendo hash y datos...")
            
            # Verificar que existe el campo hash
            if 'hash' not in qr_data:
                print(f"⚠️  Campo 'hash' no encontrado en QR")
                return {
                    'status': 'error',
                    'message': 'Hash field not found in QR data',
                    'hash': None,
                    'datos_qr': qr_data,
                    'datos_extraidos': None
                }
            
            hash_hex = qr_data['hash']
        
            return {
                'status': 'success',
                'hash': hash_hex,
                'datos_qr': qr_data,
                'qr_path': qr_path,
                'mensaje': 'Hash y datos obtenidos exitosamente'
            }
        
        except Exception as e:
            print(f"❌ Error obteniendo hash desde QR: {e}")
            import traceback
            traceback.print_exc()
            return {
                'status': 'error',
                'message': str(e),
                'hash': None,
                'datos_qr': None,
                'datos_extraidos': None
            }

    def mostrar_detalles_credencial(self, user_id):
        """
        Obtiene los detalles de una credencial
        
        Args:
            user_id: ID del usuario
            
        Returns:
            dict: Detalles de la credencial o vacío si no existe
        """
        try:
            credencial = self.obtener_credencial(user_id)
            metadata = self.obtener_metadata_credencial(user_id)
            
            if not credencial or not metadata:
                print(f"❌ No se encontró credencial para usuario {user_id}")
                return {}
            
            # Usuario
            subject = credencial.get('credentialSubject', {})
            biometric = subject.get('biometricBinding', {})
            issuer = credencial.get('issuer', {})
            
            details = {
                'usuario': subject.get('name'),
                'id_usuario': user_id,
                'tipo': metadata.get('cert_type'),
                'emitida': credencial.get('issuanceDate'),
                'expira': credencial.get('expirationDate'),
                'emitida_localmente': metadata.get('emitted_at'),
                'tx_hash': metadata.get('tx_hash'),
                'credential_hash': metadata.get('credential_hash'),
                'qr_path': metadata.get('qr_path'),
                'tipo_biometrico': biometric.get('type'),
                'template_id': biometric.get('templateId'),
                'emisor': issuer.get('name')
            }
            
            print("\n" + "="*80)
            print("DETALLES DE CREDENCIAL")
            print("="*80)
            for k, v in details.items():
                print(f"{k}: {v}")
            print("="*80)
            
            return details
            
        except Exception as e:
            print(f"❌ Error mostrando detalles: {e}")
            return {}
    
    def listar_todas_credenciales(self):
        """
        Lista todas las credenciales almacenadas usando datos del QR.
        
        Returns:
            list: Lista de diccionarios con ID, Nombre, Tipo, Vencimiento y Estado
        """
        try:
            credenciales_list = []
            credenciales_ids = []
            
            # Buscar todos los archivos JSON
            for file in os.listdir(self.credentials_dir):
                if file.endswith('_credential.json'):
                    user_id_str = file.replace('_credential.json', '')
                    try:
                        user_id = int(user_id_str)
                        credenciales_ids.append(user_id)
                    except ValueError:
                        pass
            
            print("\n" + "="*80)
            print(f"CREDENCIALES ALMACENADAS: {len(credenciales_ids)}")
            print("="*80)
            
            for user_id in sorted(credenciales_ids):
                # Obtener datos del QR
                qr_data = self._obtener_datos_qr(user_id)
                
                if qr_data:
                    nombre = qr_data.get('name', 'Desconocido')
                    tipo = qr_data.get('type', 'N/A')
                    exp = qr_data.get('exp', 'N/A')
                    
                    # Convertir fecha de vencimiento
                    if exp != 'N/A':
                        try:
                            exp_datetime = datetime.fromtimestamp(exp) if isinstance(exp, (int, float)) else datetime.fromisoformat(str(exp))
                            exp_str = exp_datetime.strftime('%Y-%m-%d')
                        except:
                            exp_str = str(exp)
                    else:
                        exp_str = "N/A"
                    
                    # Determinar estado
                    try:
                        exp_timestamp = exp if isinstance(exp, (int, float)) else datetime.fromisoformat(str(exp)).timestamp()
                        estado = 'Vigente' if exp_timestamp > time.time() else 'Vencida'
                    except:
                        estado = 'Desconocido'
                    
                    cred_obj = {
                        'uid': user_id,
                        'nombre': nombre,
                        'tipo': tipo,
                        'vencimiento': exp_str,
                        'estado': estado
                    }
                    credenciales_list.append(cred_obj)
                    
                    print(f"[{user_id}] {nombre} | Tipo: {tipo} | Vencimiento: {exp_str} | Estado: {estado}")
            
            print("="*80 + "\n")
            return credenciales_list
        
        except Exception as e:
            print(f"❌ Error listando credenciales: {e}")
            return []

    def _obtener_datos_qr(self, user_id):
        """
        Obtiene los datos del código QR de una credencial.
        
        Args:
            user_id: ID del usuario
        
        Returns:
            dict: Datos del QR o None si hay error
        """
        try:
            qr_path = self._get_qr_path(user_id)
            
            if not os.path.exists(qr_path):
                return None
            
            imagen = Image.open(qr_path)
            qr_codes = decode(imagen)
            
            if not qr_codes:
                return None
            
            qr_data_str = qr_codes[0].data.decode('utf-8')
            qr_data = json.loads(qr_data_str)
            
            return qr_data
        
        except Exception:
            return None
    
    def revocar_credencial_por_hash(self, credential_hash, credential_contract=None, account=None, gas=100000):
        """
        Revoca una credencial en blockchain usando su hash
        
        Args:
            credential_hash: Hash de la credencial (formato hex o bytes)
            credential_contract: Instancia del contrato (obligatorio)
            account: Cuenta/wallet que ejecuta la transacción (obligatorio)
            gas: Límite de gas para la transacción (por defecto 100000)
        
        Returns:
            dict: {
                'status': 'success'|'error',
                'tx_hash': hash_transaccion,
                'credential_hash': hash_credencial,
                'message': mensaje_descriptivo
            }
        """
        try:
            # === VALIDACIONES ===
            if not credential_contract:
                print("⚠️ No se puede revocar sin contrato disponible")
                return {
                    'status': 'error',
                    'message': 'Contract not available'
                }
            
            if not account:
                print("⚠️ No se puede revocar sin cuenta/wallet")
                return {
                    'status': 'error',
                    'message': 'Account not provided'
                }
            
            if not credential_hash:
                print("⚠️ Hash de credencial vacío")
                return {
                    'status': 'error',
                    'message': 'Credential hash is empty'
                }
            
            # === CONVERTIR HASH A BYTES32 ===
            if isinstance(credential_hash, str):
                if credential_hash.startswith('0x'):
                    cred_hash_bytes = bytes.fromhex(credential_hash[2:])
                else:
                    cred_hash_bytes = bytes.fromhex(credential_hash)
                cred_hash_hex = '0x' + cred_hash_bytes.hex()
            else:
                cred_hash_bytes = credential_hash
                cred_hash_hex = '0x' + cred_hash_bytes.hex()
            
            print(f"🔄 Revocando credencial...")
            print(f"   Hash: {cred_hash_hex}")
            print(f"   Cuenta: {account.address}")
            
            # === VERIFICAR QUE LA CREDENCIAL EXISTE EN BLOCKCHAIN ===
            try:
                result = credential_contract.functions.getCertification(cred_hash_bytes).call()
                issuer, issued_at, expires_at, is_revoked, cert_type, is_valid, metadata = result
                
                if issued_at == 0:
                    print(f"❌ La credencial no existe en blockchain")
                    return {
                        'status': 'error',
                        'message': 'Credential hash not found in blockchain',
                        'credential_hash': cred_hash_hex
                    }
                
                # Mostrar información de la credencial
                print(f"\n📋 Información de la credencial:")
                print(f"   Tipo: {cert_type}")
                print(f"   Emisor: {issuer}")
                print(f"   Estado: {'🔴 REVOCADA' if is_revoked else ('🟢 VÁLIDA' if is_valid else '🟡 EXPIRADA')}")
                
                if is_revoked:
                    print(f"\n❌ La credencial ya está revocada")
                    return {
                        'status': 'error',
                        'message': 'Certification already revoked',
                        'credential_hash': cred_hash_hex
                    }
                
                print()
            
            except Exception as e:
                print(f"⚠️  Error verificando en blockchain: {e}")
                return {
                    'status': 'error',
                    'message': f'Verification error: {str(e)}',
                    'credential_hash': cred_hash_hex
                }
            
            # === EJECUTAR TRANSACCIÓN DE REVOCACIÓN ===
            try:
                print("📝 Construyendo transacción...")
                
                # Construir transacción
                tx = credential_contract.functions.revokeCertification(
                    cred_hash_bytes
                ).build_transaction({
                    'from': account.address,
                    'gas': gas,
                    'gasPrice': account.web3.eth.gas_price,
                    'nonce': account.web3.eth.get_transaction_count(account.address)
                })
                
                print("🔐 Firmando transacción...")
                
                # Firmar transacción
                signed_tx = account.sign_transaction(tx)
                
                print("📤 Enviando transacción a blockchain...")
                
                # Enviar transacción
                tx_hash = account.web3.eth.send_raw_transaction(signed_tx.raw_transaction)
                
                print(f"✅ Transacción enviada exitosamente")
                print(f"   TX Hash: {tx_hash.hex()}")
                print(f"   Esperando confirmación...")
                
                # Esperar confirmación (opcional pero recomendado)
                receipt = account.web3.eth.wait_for_transaction_receipt(tx_hash, timeout=300)
                
                if receipt['status'] == 1:
                    print(f"\n✅ ¡Credencial revocada en blockchain!")
                    print(f"   Block: {receipt['blockNumber']}")
                    print(f"   Gas usado: {receipt['gasUsed']}")
                    
                    return {
                        'status': 'success',
                        'tx_hash': tx_hash.hex(),
                        'credential_hash': cred_hash_hex,
                        'block_number': receipt['blockNumber'],
                        'gas_used': receipt['gasUsed'],
                        'message': 'Credential revoked successfully'
                    }
                else:
                    print(f"❌ Transacción falló en blockchain")
                    return {
                        'status': 'error',
                        'tx_hash': tx_hash.hex(),
                        'message': 'Transaction failed on blockchain',
                        'credential_hash': cred_hash_hex,
                        'receipt': receipt
                    }
            
            except ValueError as ve:
                error_msg = str(ve)
                if "already revoked" in error_msg.lower():
                    print(f"❌ La credencial ya está revocada")
                    return {
                        'status': 'error',
                        'message': 'Certification already revoked',
                        'credential_hash': cred_hash_hex
                    }
                elif "does not exist" in error_msg.lower():
                    print(f"❌ La credencial no existe en blockchain")
                    return {
                        'status': 'error',
                        'message': 'Certification does not exist',
                        'credential_hash': cred_hash_hex
                    }
                elif "not authorized" in error_msg.lower():
                    print(f"❌ No tienes permisos para revocar esta credencial")
                    print(f"   Solo el emisor o admin pueden revocar")
                    return {
                        'status': 'error',
                        'message': 'Not authorized to revoke this certification',
                        'credential_hash': cred_hash_hex
                    }
                else:
                    raise ve
            
            except Exception as e:
                print(f"❌ Error ejecutando transacción: {e}")
                import traceback
                traceback.print_exc()
                return {
                    'status': 'error',
                    'message': f'Transaction error: {str(e)}',
                    'credential_hash': cred_hash_hex
                }
        
        except Exception as e:
            print(f"❌ Error revocando credencial: {e}")
            import traceback
            traceback.print_exc()
            return {
                'status': 'error',
                'message': str(e)
            }
    
    def eliminar_archivos_credencial(self, user_id):
        """
        Elimina los archivos locales de una credencial
        (No elimina de blockchain, solo locales)
        
        Args:
            user_id: ID del usuario
        
        Returns:
            bool: True si fue eliminado
        """
        try:
            json_path = self._get_json_path(user_id)
            metadata_path = self._get_metadata_path(user_id)
            qr_path = self._get_qr_path(user_id)
            
            if os.path.exists(json_path):
                os.remove(json_path)
            
            if os.path.exists(metadata_path):
                os.remove(metadata_path)
            
            if os.path.exists(qr_path):
                os.remove(qr_path)
            
            print(f"✅ Archivos de credencial eliminados para usuario {user_id}")
            return True
        
        except Exception as e:
            print(f"❌ Error eliminando archivos: {e}")
            return False
    
    # =========================================================================
    # FUNCIONES PRIVADAS
    # =========================================================================
    
    def _guardar_credencial_json(self, user_id, credencial):
        """Guarda la credencial en JSON"""
        try:
            path = self._get_json_path(user_id)
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(credencial, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"❌ Error guardando JSON: {e}")
    
    def _guardar_metadata(self, user_id, metadata):
        """Guarda la metadata de la credencial"""
        try:
            path = self._get_metadata_path(user_id)
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(metadata, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"❌ Error guardando metadata: {e}")
    
    def _guardar_qr_como_json(self, user_id, qr_data, account=None, issuer_address=None, name=None):
        """
        Guarda los datos del QR HÍBRIDO válido en un archivo JSON con formato W3C
        VerifiableCredential para poder usarlo luego cuando se abra el candado
        
        El QR híbrido contiene:
        - hash: SHA-256 de la credencial
        - id, type, exp, sub: Datos de identificación
        - name, bio: Información del usuario
        - issuer, issuer_name: Información del emisor
        
        Args:
            user_id: ID del usuario
            qr_data: Diccionario con los datos del QR HÍBRIDO
            account: Cuenta/wallet para obtener dirección del emisor (opcional)
            issuer_address: Dirección del emisor si ya la tienes (opcional)
            name: Nombre del usuario (opcional)
        
        Returns:
            bool: True si se guardó correctamente
        """
        try:
            # ====================================================================
            # EXTRAER DATOS DEL QR HÍBRIDO
            # ====================================================================
            
            # Datos prioritarios del QR
            qr_hash = qr_data.get('hash')  # ← Hash de la credencial (importante)
            credential_id = qr_data.get('id', f"did:example:credential#{user_id}")
            cert_type = qr_data.get('type', 'EXOSKELETON_BASIC')
            fecha_expiracion = qr_data.get('exp')
            subject_did = qr_data.get('sub', f"did:example:user#{user_id}")
            fingerprint_id = qr_data.get('bio', 'unknown')
            
            # Datos de usuario y emisor del QR
            nombre_usuario = name if name else qr_data.get('name', 'Usuario Desconocido')
            issuer_from_qr = qr_data.get('issuer')
            issuer_name_from_qr = qr_data.get('issuer_name')
            
            # Usar dirección del emisor
            issuer_did = issuer_address
            if not issuer_did and issuer_from_qr:
                issuer_did = issuer_from_qr
            elif not issuer_did and account and hasattr(account, 'address'):
                issuer_did = f"did:ethr:amoy:{account.address}"
            elif not issuer_did:
                issuer_did = "did:example:issuer#sistema"
            
            # Usar nombre del emisor
            issuer_name = issuer_name_from_qr if issuer_name_from_qr else os.getenv("ISSUER_NAME", "Sistema de Capacitación")
            
            # ====================================================================
            # CONVERTIR FECHAS
            # ====================================================================
            
            from datetime import datetime
            issued_at = datetime.now()
            
            try:
                expires_at = datetime.fromisoformat(fecha_expiracion.replace('+00:00', '').replace('Z', ''))
            except:
                expires_at = datetime.now()
            
            # ====================================================================
            # CREAR ESTRUCTURA W3C VerifiableCredential
            # ====================================================================
            
            credential_w3c = {
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://www.w3.org/2018/credentials/examples/v1"
                ],
                "id": credential_id,
                "type": ["VerifiableCredential", "ExoskeletonCertification"],
                "issuer": {
                    "id": issuer_did,
                    "name": issuer_name
                },
                "issuanceDate": issued_at.isoformat() + "Z",
                "expirationDate": expires_at.isoformat() + "Z",
                "credentialSubject": {
                    "id": subject_did,
                    "name": nombre_usuario,
                    "certification": {
                        "type": cert_type,
                        "level": "OPERATOR",
                        "equipment": "Textile Exoskeleton - Load Vest"
                    },
                    "biometricBinding": {
                        "type": "fingerprint",
                        "templateId": fingerprint_id,
                        "registrationDate": issued_at.isoformat() + "Z"
                    }
                },
                "metadata": {
                    "origen": "qr_escaneo_hibrido",
                    "fecha_guardado": issued_at.isoformat(),
                    "credential_hash": qr_hash,  # ← Hash del QR (importante para verificación)
                    "qr_completo": qr_data  # ← Guardar datos completos del QR
                }
            }
            
            # ====================================================================
            # GUARDAR COMO JSON
            # ====================================================================
            
            json_path = self._get_json_path(user_id)
            
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(credential_w3c, f, indent=2, ensure_ascii=False)
            
            # ====================================================================
            # MOSTRAR INFORMACIÓN GUARDADA
            # ====================================================================
            
            print(f"\n✅ Credencial guardada localmente (formato W3C)")
            print(f"   📄 Archivo: {json_path}")
            print(f"   👤 Usuario: {nombre_usuario}")
            print(f"   🎯 Tipo: {cert_type}")
            print(f"   📅 Expira: {fecha_expiracion}")
            print(f"   🔐 Hash: {qr_hash[:20]}..." if qr_hash else "   🔐 Hash: No disponible")
            print(f"   🏢 Emisor: {issuer_name}")
            
            return True
        
        except Exception as e:
            print(f"❌ Error guardando credencial: {e}")
            import traceback
            traceback.print_exc()
            return False

    def _generar_qr(self, user_id, qr_data):
        """
        Genera un código QR con los datos de la credencial
        
        Args:
            user_id: ID del usuario
            qr_data: Datos en JSON a codificar en el QR
        
        Returns:
            str: Ruta del archivo QR generado
        """
        try:
            import qrcode
            
            # Convertir datos a JSON de forma determinista
            if isinstance(qr_data, dict):
                qr_json_str = json.dumps(qr_data, sort_keys=True, separators=(',', ':'))
            else:
                qr_json_str = qr_data
            
            # Crear código QR con parámetros CONSISTENTES
            qr_generator = qrcode.QRCode(
                version=1,
                error_correction=qrcode.constants.ERROR_CORRECT_H,  # Consistente
                box_size=10,
                border=4
            )
            qr_generator.add_data(qr_json_str)
            qr_generator.make(fit=True)
            
            # Generar imagen
            img = qr_generator.make_image(fill_color="black", back_color="white")
            
            qr_path = self._get_qr_path(user_id)
            img.save(qr_path)
            
            print(f"✅ QR generado: {qr_path}")
            return qr_path
        
        except Exception as e:
            print(f"❌ Error generando QR: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def _guardar_qr_escanado_como_png(self, user_id, qr_data):
            """
            Genera una imagen PNG del código QR desde los datos escanados
            y la guarda en la carpeta de credenciales
            
            Args:
                user_id: ID del usuario
                qr_data: Diccionario con los datos del QR escanado
            
            Returns:
                str: Ruta del archivo PNG generado, o None si falló
            """
            try:
                import qrcode
                
                print("📸 Generando PNG del QR escanado...")
                
                # Convertir datos a JSON para generar el código QR
                qr_json_str = json.dumps(qr_data)
                
                # Crear código QR
                qr_generator = qrcode.QRCode(
                    version=1,
                    error_correction=qrcode.constants.ERROR_CORRECT_H,
                    box_size=10,
                    border=4
                )
                qr_generator.add_data(qr_json_str)
                qr_generator.make(fit=True)
                
                # Generar imagen
                qr_image = qr_generator.make_image(fill_color="black", back_color="white")
                
                # Guardar en la carpeta de credenciales
                qr_path = self._get_qr_path(user_id)
                qr_image.save(qr_path)
                
                print(f"✅ QR PNG guardado")
                print(f"   Archivo: {qr_path}")
                
                return qr_path
            
            except Exception as e:
                print(f"❌ Error generando PNG del QR: {e}")
                import traceback
                traceback.print_exc()
                return None

    def _get_json_path(self, user_id):
        """Retorna ruta del archivo JSON"""
        return os.path.join(self.credentials_dir, f"{user_id}_credential.json")
    
    def _get_metadata_path(self, user_id):
        """Retorna ruta del archivo metadata"""
        return os.path.join(self.credentials_dir, f"{user_id}_metadata.json")
    
    def _get_qr_path(self, user_id):
        """Retorna ruta del archivo QR"""
        return os.path.join(self.credentials_dir, f"{user_id}_qr_code.png")
    
    def buscar_credencial_por_hash(self, credential_hash, credential_contract=None):
        """
        Busca una credencial en blockchain por su hash
        Combina datos on-chain con datos locales para desplegar información completa
    
        Args:
            credential_hash: Hash de la credencial (formato hex o bytes)
            credential_contract: Instancia del contrato inteligente
    
        Returns:
            dict: {
                'status': 'success'|'not_found'|'error',
                'blockchain_data': {...},
                'local_data': {...},
                'is_valid': bool,
                'display_info': {...}
            }
        """
        try:
            if not credential_contract:
                print("⚠️ No se puede consultar sin contrato disponible")
                return {'status': 'error', 'message': 'Contract not available'}
            
            # Convertir hash a bytes32 si está en formato hex
            if isinstance(credential_hash, str):
                if credential_hash.startswith('0x'):
                    credential_hash = bytes.fromhex(credential_hash[2:])
                else:
                    credential_hash = bytes.fromhex(credential_hash)
            
            print(f"🔍 Buscando credencial en blockchain...")
            print(f"   Hash: {credential_hash.hex()}")
            
            # Consultar blockchain
            try:
                result = credential_contract.functions.getCertification(
                    credential_hash
                ).call()
                
                # Desempacar resultado
                issuer, issued_at, expires_at, is_revoked, cert_type, is_valid, metadata = result
                
            except Exception as e:
                print(f"❌ Error consultando blockchain: {e}")
                return {
                    'status': 'error',
                    'message': str(e)
                }
            
            # Si no existe (issued_at == 0)
            if issued_at == 0:
                print(f"❌ No se encontró credencial con este hash en blockchain")
                return {
                    'status': 'not_found',
                    'message': 'Credential hash not found in blockchain'
                }
            
            # Datos on-chain
            from datetime import datetime, timedelta
            blockchain_data = {
                'hash': credential_hash.hex(),
                'issuer': issuer,
                'issued_at': issued_at,
                'issued_at_readable': datetime.fromtimestamp(issued_at).isoformat(),
                'expires_at': expires_at,
                'expires_at_readable': datetime.fromtimestamp(expires_at).isoformat(),
                'is_revoked': is_revoked,
                'cert_type': cert_type,
                'is_valid': is_valid,
                'metadata': metadata
            }
            
            # Buscar datos locales (JSON y metadata)
            local_data = self._buscar_credencial_local_por_hash(credential_hash.hex())
            
            # Información de usuario si se encontró localmente
            user_id = None
            if local_data:
                user_id = local_data.get('user_id')
            
            # Información para desplegar
            days_until_expiration = max(0, (expires_at - int(datetime.now().timestamp())) // (24 * 3600))
            
            display_info = {
                'hash': credential_hash.hex(),
                'user_id': user_id,
                'nombre': local_data.get('nombre') if local_data else 'Desconocido',
                'cert_type': cert_type,
                'issued_date': datetime.fromtimestamp(issued_at).strftime("%d/%m/%Y %H:%M"),
                'expiration_date': datetime.fromtimestamp(expires_at).strftime("%d/%m/%Y %H:%M"),
                'days_remaining': days_until_expiration,
                'status': self._get_credential_status(is_valid, is_revoked),
                'issuer': issuer,
                'qr_path': local_data.get('qr_path') if local_data else None
            }
            
            return {
                'status': 'success',
                'blockchain_data': blockchain_data,
                'local_data': local_data,
                'is_valid': is_valid,
                'display_info': display_info
            }
        
        except Exception as e:
            print(f"❌ Error en búsqueda: {e}")
            import traceback
            traceback.print_exc()
            return {
                'status': 'error',
                'message': str(e)
            }

    def _buscar_credencial_local_por_hash(self, credential_hash_hex):
        """
        Busca una credencial local por su hash
        
        Args:
            credential_hash_hex: Hash en formato hexadecimal
        
        Returns:
            dict: Datos locales encontrados o None
        """
        try:
            # Recorrer todos los archivos de metadata
            for file in os.listdir(self.credentials_dir):
                if file.endswith('_metadata.json'):
                    try:
                        user_id_str = file.replace('_metadata.json', '')
                        user_id = int(user_id_str)
                        
                        metadata_path = os.path.join(self.credentials_dir, file)
                        with open(metadata_path, 'r', encoding='utf-8') as f:
                            metadata = json.load(f)
                        
                        # Comparar hashes
                        if metadata.get('credential_hash') == credential_hash_hex:
                            # Encontrado, cargar también el JSON
                            credential = self.obtener_credencial(user_id)
                            
                            if credential:
                                subject = credential.get('credentialSubject', {})
                                return {
                                    'user_id': user_id,
                                    'nombre': subject.get('name', 'Desconocido'),
                                    'fingerprint_id': metadata.get('fingerprint_id'),
                                    'validity_days': metadata.get('validity_days'),
                                    'emitted_at': metadata.get('emitted_at'),
                                    'qr_path': metadata.get('qr_path'),
                                    'tx_hash': metadata.get('tx_hash')
                                }
                    
                    except (ValueError, json.JSONDecodeError):
                        continue
            
            return None
        
        except Exception as e:
            print(f"⚠️ Error buscando credencial local: {e}")
            return None

    def _get_credential_status(self, is_valid, is_revoked):
        """
        Determina el estado de la credencial para desplegar
        
        Args:
            is_valid: Booleano de validez on-chain
            is_revoked: Booleano de revocación
        
        Returns:
            str: Estado descriptivo
        """
        if is_revoked:
            return "🔴 REVOCADA"
        elif is_valid:
            return "🟢 VÁLIDA"
        else:
            return "🟡 EXPIRADA"

    def desplegar_credencial_blockchain(self, credential_hash, credential_contract=None):
        """
        Despliega la información completa de una credencial desde blockchain
        
        Args:
            credential_hash: Hash de la credencial
            credential_contract: Instancia del contrato
        """
        try:
            resultado = self.buscar_credencial_por_hash(credential_hash, credential_contract)
            
            if resultado['status'] != 'success':
                print(f"❌ {resultado.get('message', 'Error desconocido')}")
                return
            
            display = resultado['display_info']
            blockchain = resultado['blockchain_data']
            local = resultado.get('local_data', {})
            
            print("\n" + "="*80)
            print("📜 INFORMACIÓN DE CREDENCIAL EN BLOCKCHAIN")
            print("="*80)
            
            # Estado
            print(f"\nEstado: {display['status']}")
            
            # Usuario
            if display['user_id']:
                print(f"Usuario ID: {display['user_id']}")
            print(f"Nombre: {display['nombre']}")
            
            # Certificación
            print(f"\nTipo: {display['cert_type']}")
            print(f"Emisor: {blockchain['issuer']}")
            
            # Fechas
            print(f"\nEmitida: {display['issued_date']}")
            print(f"Expira: {display['expiration_date']}")
            print(f"Días restantes: {display['days_remaining']}")
            
            # Hash
            print(f"\nHash (Blockchain): {display['hash']}")
            
            # Datos locales si existen
            if local:
                print(f"\n--- DATOS LOCALES ---")
                if local.get('fingerprint_id'):
                    print(f"ID Huella: {local['fingerprint_id']}")
                if local.get('tx_hash'):
                    print(f"TX Hash: {local['tx_hash']}")
                if local.get('qr_path'):
                    print(f"QR: {local['qr_path']}")
            
            # Metadata adicional
            if blockchain['metadata']:
                print(f"\nMetadata: {blockchain['metadata']}")
            
            print("\n" + "="*80)
        
        except Exception as e:
            print(f"❌ Error desplegando credencial: {e}")
            import traceback
            traceback.print_exc()

    # =========================================================================
    # NUEVAS FUNCIONES DE ESTADÍSTICAS
    # =========================================================================
    
    def obtener_estadisticas_certificados(self, credential_contract):
        """
        Obtiene estadísticas generales de certificados del contrato
        
        Args:
            credential_contract: Instancia del contrato inteligente
        
        Returns:
            dict: Estadísticas básicas
        """
        try:
            print("📊 Obteniendo estadísticas del contrato...")
            
            stats = credential_contract.functions.getStats().call()
            total_certs, active_certs, total_issuers, is_paused = stats
            
            estadisticas = {
                'total_certificados': total_certs,
                'certificados_activos': active_certs,
                'certificados_revocados': total_certs - active_certs,
                'total_emisores': total_issuers,
                'contrato_pausado': is_paused,
                'porcentaje_activos': (active_certs / total_certs * 100) if total_certs > 0 else 0
            }
            
            return estadisticas
        
        except Exception as e:
            print(f"❌ Error obteniendo estadísticas: {e}")
            return None
    
    def mostrar_estadisticas_certificados(self, credential_contract):
        """
        Despliega las estadísticas en formato visual
        
        Args:
            credential_contract: Instancia del contrato inteligente
        """
        try:
            stats = self.obtener_estadisticas_certificados(credential_contract)
            
            if not stats:
                print("❌ No se pudieron obtener estadísticas")
                return
            
            print("\n" + "="*60)
            print("📊 ESTADÍSTICAS DE CERTIFICADOS")
            print("="*60)
            
            print(f"\n📜 Total de Certificados: {stats['total_certificados']}")
            print(f"🟢 Certificados Activos: {stats['certificados_activos']}")
            print(f"   Porcentaje: {stats['porcentaje_activos']:.1f}%")
            print(f"🔴 Certificados Revocados: {stats['certificados_revocados']}")
            print(f"\n👤 Total de Emisores: {stats['total_emisores']}")
            
            if stats['contrato_pausado']:
                print(f"\n⏸️  Estado: PAUSADO")
            else:
                print(f"\n▶️  Estado: ACTIVO")
            
            print("="*60 + "\n")
        
        except Exception as e:
            print(f"❌ Error mostrando estadísticas: {e}")
    
    def obtener_cantidad_certificados_totales(self, credential_contract):
        """Obtiene solo la cantidad TOTAL de certificados"""
        try:
            stats = credential_contract.functions.getStats().call()
            total_certs = stats[0]
            print(f"📊 Total de certificados: {total_certs}")
            return total_certs
        except Exception as e:
            print(f"❌ Error: {e}")
            return 0
    
    def obtener_cantidad_certificados_activos(self, credential_contract):
        """Obtiene solo la cantidad de certificados ACTIVOS"""
        try:
            stats = credential_contract.functions.getStats().call()
            active_certs = stats[1]
            print(f"🟢 Certificados activos: {active_certs}")
            return active_certs
        except Exception as e:
            print(f"❌ Error: {e}")
            return 0
    
    def obtener_cantidad_certificados_revocados(self, credential_contract):
        """Obtiene la cantidad de certificados REVOCADOS"""
        try:
            stats = credential_contract.functions.getStats().call()
            total_certs = stats[0]
            active_certs = stats[1]
            revoked_certs = total_certs - active_certs
            print(f"🔴 Certificados revocados: {revoked_certs}")
            return revoked_certs
        except Exception as e:
            print(f"❌ Error: {e}")
            return 0
    
    def obtener_cantidad_emisores(self, credential_contract):
        """Obtiene la cantidad total de EMISORES autorizados"""
        try:
            stats = credential_contract.functions.getStats().call()
            total_issuers = stats[2]
            print(f"👤 Total de emisores: {total_issuers}")
            return total_issuers
        except Exception as e:
            print(f"❌ Error: {e}")
            return 0
    
    def obtener_estadisticas_avanzadas(self, credential_contract):
        """
        Obtiene estadísticas avanzadas combinando blockchain + datos locales
        
        Args:
            credential_contract: Instancia del contrato
        
        Returns:
            dict: Estadísticas detalladas
        """
        try:
            print("📊 Obteniendo estadísticas avanzadas...")
            
            # Estadísticas del contrato
            stats = credential_contract.functions.getStats().call()
            total_certs, active_certs, total_issuers, is_paused = stats
            
            # Estadísticas locales
            local_stats = {
                'archivos_locales': 0,
                'con_qr': 0,
                'con_metadata': 0
            }
            
            for file in os.listdir(self.credentials_dir):
                if file.endswith('_credential.json'):
                    local_stats['archivos_locales'] += 1
                elif file.endswith('_qr_code.png'):
                    local_stats['con_qr'] += 1
                elif file.endswith('_metadata.json'):
                    local_stats['con_metadata'] += 1
            
            estadisticas_avanzadas = {
                'blockchain': {
                    'total': total_certs,
                    'activos': active_certs,
                    'revocados': total_certs - active_certs,
                    'emisores': total_issuers,
                    'pausado': is_paused
                },
                'local': local_stats,
                'sincronizacion': {
                    'certificados_con_datos_locales': local_stats['archivos_locales'],
                    'sync_completo': local_stats['archivos_locales'] == total_certs,
                    'diferencia': total_certs - local_stats['archivos_locales']
                }
            }
            
            return estadisticas_avanzadas
        
        except Exception as e:
            print(f"❌ Error obteniendo estadísticas avanzadas: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def mostrar_estadisticas_avanzadas(self, credential_contract):
        """
        Despliega estadísticas avanzadas en formato visual
        
        Args:
            credential_contract: Instancia del contrato
        """
        try:
            stats = self.obtener_estadisticas_avanzadas(credential_contract)
            
            if not stats:
                print("❌ No se pudieron obtener estadísticas")
                return
            
            print("\n" + "="*80)
            print("📊 ESTADÍSTICAS AVANZADAS DE CERTIFICADOS")
            print("="*80)
            
            # BLOCKCHAIN
            print("\n🔗 BLOCKCHAIN:")
            print(f"   Total de certificados: {stats['blockchain']['total']}")
            print(f"   Certificados activos: {stats['blockchain']['activos']}")
            print(f"   Certificados revocados: {stats['blockchain']['revocados']}")
            print(f"   Emisores autorizados: {stats['blockchain']['emisores']}")
            
            if stats['blockchain']['pausado']:
                print(f"   Estado: ⏸️  PAUSADO")
            else:
                print(f"   Estado: ▶️  ACTIVO")
            
            # ARCHIVOS LOCALES
            print("\n💾 ARCHIVOS LOCALES:")
            print(f"   Total de archivos JSON: {stats['local']['archivos_locales']}")
            print(f"   Con código QR: {stats['local']['con_qr']}")
            print(f"   Con metadata: {stats['local']['con_metadata']}")
            
            # SINCRONIZACIÓN
            print("\n🔄 SINCRONIZACIÓN:")
            print(f"   Certificados con datos locales: {stats['sincronizacion']['certificados_con_datos_locales']}")
            
            if stats['sincronizacion']['sync_completo']:
                print(f"   ✅ Sistema sincronizado completamente")
            else:
                diferencia = stats['sincronizacion']['diferencia']
                print(f"   ⚠️  Diferencia: {diferencia} certificados sin datos locales")
            
            print("\n" + "="*80 + "\n")
        
        except Exception as e:
            print(f"❌ Error mostrando estadísticas avanzadas: {e}")
            import traceback
            traceback.print_exc()
    
    def obtener_resumen_rapido(self, credential_contract):
        """
        Obtiene un resumen rápido de estadísticas
        
        Args:
            credential_contract: Instancia del contrato
        
        Returns:
            str: Resumen
        """
        try:
            stats = credential_contract.functions.getStats().call()
            total, active, issuers, paused = stats
            
            resumen = f"📊 {total} certificados totales | 🟢 {active} activos | 🔴 {total-active} revocados | 👤 {issuers} emisores"
            print(resumen)
            return resumen
        
        except Exception as e:
            print(f"❌ Error: {e}")
            return ""

# ============================================================================
# EJEMPLO DE USO (para testing)
# ============================================================================

# if __name__ == "__main__":
#     # Crear manager
#     manager = CredentialManager()
    
#     # Emitir credencial de prueba
#     resultado = manager.emitir_credencial_usuario(
#         user_id=1,
#         nombre="Test User",
#         fingerprint_id="test-fingerprint-123",
#         cert_type="EXOSKELETON_BASIC"
#     )
    
#     print(resultado)
    
#     # Listar todas
#     manager.listar_todas_credenciales()
    
#     # Mostrar detalles
#     manager.mostrar_detalles_credencial(1)