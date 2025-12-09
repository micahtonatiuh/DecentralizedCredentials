import json
import hashlib
from datetime import datetime, timedelta
from typing import Dict
import secrets
import qrcode
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct
from dotenv import load_dotenv
import os

# Obtener el directorio del script actual
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Ruta absoluta del archivo .env basado en la ubicación del script
load_dotenv()
validity_days = int(os.getenv("VALIDITY_DAYS"))

# === CONFIGURACIÓN ===
CREDENTIAL_CONTRACT_ADDRESS = os.getenv("CREDENTIAL_CONTRACT_ADDRESS")
RPC_URL = os.getenv("RPC_URL")
PRIVATE_KEY = os.getenv("PRIVATE_KEY")
ISSUER_NAME = os.getenv("ISSUER_NAME", "Certified Training Institute MX")

# Validar
if not all([CREDENTIAL_CONTRACT_ADDRESS, RPC_URL, PRIVATE_KEY]):
    print("❌ Faltan variables en .env:")
    print(f"   CREDENTIAL_CONTRACT_ADDRESS: {CREDENTIAL_CONTRACT_ADDRESS}")
    print(f"   RPC_URL: {RPC_URL}")
    print(f"   PRIVATE_KEY: {'*' * 10 if PRIVATE_KEY else 'NO SET'}")
    raise ValueError("Faltan variables en .env. Revisa el archivo.")

# Cargar ABI del contrato de credenciales
try:
    # Obtener nombre del archivo del .env
    abi_filename = os.getenv("CREDENTIAL_ABI_PATH", "Credential_Issuer.json")
    
    # Si el path es relativo (comienza con ./), convertir a relativo al script
    if abi_filename.startswith("./"):
        abi_filename = abi_filename[2:]
    
    abi_path = os.path.join(SCRIPT_DIR, abi_filename)
    
    with open(abi_path, "r", encoding="utf-8") as f:
        abi_content = json.load(f)
    
    # Soportar ambos formatos (array directo o objeto con clave "abi")
    CONTRACT_ABI = abi_content if isinstance(abi_content, list) else abi_content["abi"]
    
    print(f"✅ ABI cargado: {abi_path}")

except FileNotFoundError:
    print(f"⚠️  Archivo no encontrado: {abi_path} (credenciales deshabilitadas)")
    CONTRACT_ABI = None
except json.JSONDecodeError:
    print(f"⚠️  Error: {abi_path} no es un JSON válido (credenciales deshabilitadas)")
    CONTRACT_ABI = None
except Exception as e:
    print(f"⚠️  Error cargando ABI: {e} (credenciales deshabilitadas)")
    CONTRACT_ABI = None


class CredentialIssuer:
    """
    Emisor de credenciales verificables W3C + Blockchain + Biometría
    ¡Para candados, exoesqueletos y acceso físico !
    """

    def __init__(self):
        self.w3 = Web3(Web3.HTTPProvider(RPC_URL))
        if not self.w3.is_connected():
            raise ConnectionError("No estás conectado a Polygon Amoy. Revisa el RPC.")

        self.account = Account.from_key(PRIVATE_KEY)
        print(f"✅ Emisor: {self.account.address}")

        # Solo conectar al contrato si el ABI está disponible
        if CONTRACT_ABI:
            self.contract = self.w3.eth.contract(
                address=Web3.to_checksum_address(CREDENTIAL_CONTRACT_ADDRESS),
                abi=CONTRACT_ABI
            )
            print(f"✅ Contrato conectado: {CREDENTIAL_CONTRACT_ADDRESS}")
        else:
            self.contract = None
            print(f"⚠️  Contrato de credenciales NO disponible (CredentialIssuer limitado)")

    def create_credential(
            self,
            subject_name: str,
            fingerprint_id: str,
            cert_type: str = "EXOSKELETON_BASIC",
            validity_days: int = None
    ) -> Dict:
        """
        Crea una credencial W3C VC 1.1 con biometría vinculada
        """
        issued_at = datetime.utcnow()
        expires_at = issued_at + timedelta(days=validity_days)
        credential_id = f"urn:uuid:{secrets.token_hex(16)}"

        # DID determinístico desde fingerprint
        did_seed = hashlib.sha256(fingerprint_id.encode()).hexdigest()[:40]
        subject_did = f"did:key:z{did_seed}"

        credential = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://www.w3.org/2018/credentials/examples/v1"
            ],
            "id": credential_id,
            "type": ["VerifiableCredential", "ExoskeletonCertification"],
            "issuer": {
                "id": f"did:ethr:sepolia:{self.account.address}",
                "name": ISSUER_NAME
            },
            "issuanceDate": issued_at.isoformat() + "Z",
            "expirationDate": expires_at.isoformat() + "Z",
            "credentialSubject": {
                "id": subject_did,
                "name": subject_name,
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
            }
        }
        return credential

    def sign_credential(self, credential: Dict) -> Dict:
        """
        Firma el hash de la credencial con ECDSA secp256k1
        """
        from eth_account.messages import encode_defunct
        
        cred_str = json.dumps(credential, sort_keys=True, separators=(',', ':'))
        cred_hash = hashlib.sha256(cred_str.encode()).digest()  # 32 bytes

        try:
            # Intentar con el método antiguo (eth_account < 0.9)
            signature = self.account.signHash(cred_hash)
        except AttributeError:
            # Si falla, usar el método nuevo (eth_account >= 0.9)
            message = encode_defunct(cred_hash)
            signature = self.account.sign_message(message)

        credential["proof"] = {
            "type": "EcdsaSecp256k1Signature2019",
            "created": datetime.utcnow().isoformat() + "Z",
            "proofPurpose": "assertionMethod",
            "verificationMethod": f"did:ethr:sepolia:{self.account.address}#controller",
            "jws": signature.signature.hex()
        }
        return credential

    def anchor_to_blockchain(self, credential: Dict, validity_days: int = None) -> str:
        """
        Ancla el hash en blockchain (inmutable y verificable)
        """
        cred_str = json.dumps(credential, sort_keys=True, separators=(',', ':'))
        cred_hash = hashlib.sha256(cred_str.encode()).digest()
        cert_type = credential["credentialSubject"]["certification"]["type"]

        metadata = credential["credentialSubject"]["id"]

        nonce = self.w3.eth.get_transaction_count(self.account.address)

        tx = self.contract.functions.issueCertification(
            cred_hash, cert_type, validity_days, metadata
        ).build_transaction({
            'chainId': int(os.getenv("CHAIN_ID")),
            'gas': 300000,
            'maxFeePerGas': self.w3.to_wei(30, 'gwei'),
            'maxPriorityFeePerGas': self.w3.to_wei(25, 'gwei'),
            'nonce': nonce,
        })

        signed_txn = self.w3.eth.account.sign_transaction(tx, PRIVATE_KEY)
        
        # Usar raw_transaction (versión nueva) o rawTransaction (versión antigua)
        raw_tx = signed_txn.raw_transaction if hasattr(signed_txn, 'raw_transaction') else signed_txn.rawTransaction
        
        tx_hash = self.w3.eth.send_raw_transaction(raw_tx)
        print(f"📤 TX enviada: {tx_hash.hex()}")

        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        print(f"✅ Confirmada en bloque: {receipt.blockNumber}")
        return tx_hash.hex()

    def issue_credential(
            self,
            subject_name: str,
            fingerprint_id: str,
            cert_type: str = "EXOSKELETON_BASIC",
            validity_days: int = 365
    ):
        if validity_days is None:
            validity_days = self.validity_days
        
        print(f"\n📜 Emitiendo credencial para: {subject_name}")
        print(f"   Validez: {validity_days} días")

        # 1. Crear
        credential = self.create_credential(subject_name, fingerprint_id, cert_type, validity_days)
        print("✅ Credencial creada")

        # 2. Firmar
        signed_credential = self.sign_credential(credential)
        print("✅ Credencial firmada")

        # 3. Anclar
        tx_hash = self.anchor_to_blockchain(signed_credential, validity_days)

        cert_hash = hashlib.sha256(json.dumps(signed_credential, sort_keys=True, separators=(',', ':')).encode()).digest()
        details = self.contract.functions.getCertification(cert_hash).call()
        print(f"📋 Detalles: {details}")

        # 4. QR Payload
        compact = {
            "id": credential["id"],
            "type": cert_type,
            "exp": credential["expirationDate"],
            "sub": credential["credentialSubject"]["id"],
            "bio": fingerprint_id
        }
        qr_data = json.dumps(compact)

        # 5. Generar QR
        qr = qrcode.QRCode(version=1, box_size=10, border=4)
        qr.add_data(qr_data)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        qr_path = "qr_code.png"
        img.save(qr_path)
        print(f"✅ QR generado: {qr_path}")

        # 6. Guardar JSON
        json_path = "froytech_credential.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(signed_credential, f, indent=2, ensure_ascii=False)
        print(f"✅ JSON guardado: {json_path}")

        # 7. Resultado
        result = {
            "status": "success",
            "credential_id": credential["id"],
            "subject": subject_name,
            "tx_hash": tx_hash,
            "explorer": f"https://sepolia.etherscan.io/tx/{tx_hash}",
            "files": [json_path, qr_path],
            "qr_payload": qr_data,
            "validity_days": validity_days
        }

        print("\n" + "="*60)
        print("✅ CREDENCIAL EMITIDA CON ÉXITO")
        print("="*60)
        print(f"ID: {result['credential_id']}")
        print(f"Validez (días): {result['validity_days']}")
        print(f"TX: {result['explorer']}")
        print(f"QR: {qr_path}")
        print(f"JSON: {json_path}")
        print("="*60)

        return result


# === VERIFICADOR (Opcional) ===
class CredentialVerifier:
    def __init__(self):
        self.w3 = Web3(Web3.HTTPProvider(RPC_URL))
        self.contract = self.w3.eth.contract(
            address=Web3.to_checksum_address(CREDENTIAL_CONTRACT_ADDRESS),
            abi=CONTRACT_ABI
        )

    def verify(self, credential_path: str) -> bool:
        with open(credential_path, "r", encoding="utf-8") as f:
            cred = json.load(f)
        cred_str = json.dumps(cred, sort_keys=True, separators=(',', ':'))
        cred_hash = hashlib.sha256(cred_str.encode()).digest()
        return self.contract.functions.verifyCertification(cred_hash).call()


# === EJECUTAR ===
if __name__ == "__main__":
    issuer = CredentialIssuer()
    result = issuer.issue_credential(
        subject_name="Froylan",
        fingerprint_id="froytech-sepolia-2025-secure-v1",
        cert_type="EXOSKELETON_EXPERT"
    )

    with open("froytech_credential.json", "r", encoding="utf-8") as f:
        signed_credential = json.load(f)

    cred_str = json.dumps(signed_credential, sort_keys=True, separators=(',', ':'))
    cred_hash = hashlib.sha256(cred_str.encode()).digest()
    hash_hex = "0x" + cred_hash.hex()

    print("\n" + "="*60)
    print("VERIFICACIÓN COMPLETA DEL HASH REGISTRADO")
    print("="*60)
    print(f"HASH REGISTRADO EN BLOCKCHAIN:")
    print(f"   {hash_hex}")
    print(f"\nUSA ESTE HASH EN EL ESP32 (fingerprintId):")
    print(f"   {hash_hex}")
    print(f"\nEJEMPLO PARA MQTT EXPLORER:")
    print(f"   Tópico: exo/biometric/verified")
    print(f"   Mensaje:")
    print(f'   {{ "userId": "Froylan", "fingerprintId": "{hash_hex}", "confidence": 100 }}')
    print("="*60)

    # Verificar al instante
    verifier = CredentialVerifier()
    is_valid = verifier.verify("froytech_credential.json")
    print(f"\nVerificación on-chain: {'VÁLIDA' if is_valid else 'NO VÁLIDA'}")