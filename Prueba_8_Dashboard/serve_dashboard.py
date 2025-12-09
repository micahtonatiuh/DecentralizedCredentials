#!/usr/bin/env python3
"""
Simple HTTP Server para el Dashboard
Sirve archivos desde la carpeta donde está este script (bundle)
Abre automáticamente en el navegador en http://localhost:8080
"""

import http.server
import socketserver
import os
import webbrowser
import json
import io
import csv
import time
from datetime import datetime
from email.parser import BytesParser
from email.policy import default as email_default_policy
from urllib.parse import urlparse, parse_qs
from dotenv import load_dotenv

import sys
import importlib

# The dashboard is intended to work ONLY with Prueba8.
# Try to import Prueba8; if missing, the server will run but API endpoints
# that require chain data will return an error.
Prueba8 = None
CONTRACT_ADDRESS = None

try:
    repo_dir = os.path.abspath(os.path.dirname(__file__))
    probable = os.path.abspath(os.path.join(repo_dir, '..', 'Prueba8', 'Prueba8'))
    if os.path.isdir(probable) and probable not in sys.path:
        sys.path.insert(0, probable)
    Prueba8 = importlib.import_module('Prueba8')
    print('Using Prueba8 module for chain integrations')
    
    # Load CONTRACT_ADDRESS from Prueba8/.env
    prueba8_env_path = os.path.abspath(os.path.join(repo_dir, '..', 'Prueba8', 'Prueba8', '.env'))
    if os.path.exists(prueba8_env_path):
        load_dotenv(prueba8_env_path)
        CONTRACT_ADDRESS = os.getenv('CONTRACT_ADDRESS')
        if CONTRACT_ADDRESS:
            print(f'✅ Contrato cargado desde .env: {CONTRACT_ADDRESS}')
except Exception as e:
    print(f'Warning: could not setup Prueba8: {e}')
    Prueba8 = None

PORT = 8080
DASHBOARD_DIR = os.path.abspath(os.path.dirname(__file__))

class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        """Servir desde la carpeta del bundle"""
        path = urlparse(path).path
        if path == '/':
            path = '/index.html'
        
        words = path.split('/')
        words = filter(None, words)
        path = DASHBOARD_DIR
        
        for word in words:
            if word in ('.', '..'):
                continue
            path = os.path.join(path, word)
        
        return path
    
    def end_headers(self):
        """Agregar headers para evitar cache de páginas"""
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Expires', '0')
        # Permitir llamadas AJAX simples desde el dashboard
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

    # ---------- Helpers para historial local ----------
    def _history_local_path(self):
        return os.path.join(DASHBOARD_DIR, 'history_table.json')

    def _load_local_history(self):
        p = self._history_local_path()
        if os.path.exists(p):
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                print('Warning: no se pudo leer history_table.json:', e)
                return []
        return []

    def _save_local_history(self, data):
        p = self._history_local_path()
        try:
            with open(p, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print('Error guardando history_table.json:', e)
            return False

    def _events_to_csv_bytes(self, events):
        # Build a CSV suitable for Excel: include UTF-8 BOM and user-friendly headers
        output = io.StringIO()
        writer = csv.writer(output)
        header = ['Fecha', 'Hora', 'Usuario', 'ID', 'Acción', 'Duración']
        writer.writerow(header)

        for e in events:
            # Normalize timestamp and split date/time
            ts = e.get('timestamp') or e.get('timestamp_apertura') or e.get('timestamp_cierre') or e.get('recorded_at') or None
            date_str = ''
            time_str = ''
            if isinstance(ts, (int, float)):
                try:
                    dt = datetime.fromtimestamp(ts)
                    date_str = dt.strftime('%Y-%m-%d')
                    time_str = dt.strftime('%H:%M:%S')
                except Exception:
                    date_str = str(ts)
            elif isinstance(ts, str) and ts:
                # try ISO format parse
                try:
                    iso = ts.replace('Z', '+00:00')
                    dt = datetime.fromisoformat(iso)
                    date_str = dt.strftime('%Y-%m-%d')
                    time_str = dt.strftime('%H:%M:%S')
                except Exception:
                    # fallback: split by space
                    parts = ts.split()
                    if len(parts) >= 2:
                        date_str = parts[0]
                        time_str = parts[1]
                    else:
                        date_str = ts

            name = e.get('nombre') or e.get('name') or e.get('usuario_nombre') or ''
            idv = e.get('user_id') or e.get('id') or e.get('device_id') or e.get('usuario_id') or ''

            # Determine action with more robust heuristics
            action = ''
            try:
                if e.get('es_denegado') or e.get('acceso_denegado') or e.get('denegado'):
                    reason = e.get('razon') or e.get('motivo') or ''
                    action = f'Acceso denegado: {reason}' if reason else 'Acceso denegado'
                elif (e.get('timestamp_apertura') and e.get('timestamp_cierre')):
                    if e.get('credencial_valida') is False:
                        action = 'Acceso sin credencial'
                    else:
                        action = 'Acceso concedido'
                elif (e.get('evento') in ('candado_abierto', 'exo_released') or e.get('event') in ('candado_abierto', 'exo_released')):
                    action = 'Exoesqueleto liberado'
                elif (e.get('evento') in ('candado_cerrado', 'exo_secured') or e.get('event') in ('candado_cerrado', 'exo_secured')):
                    action = 'Exoesqueleto asegurado'
                elif e.get('status') == 'found':
                    action = 'Exoesqueleto liberado'
                elif e.get('status') == 'notfound':
                    action = 'Huella no reconocida'
                else:
                    action = e.get('action') or e.get('evento') or e.get('event') or e.get('descripcion') or ''
            except Exception:
                action = e.get('action') or e.get('evento') or e.get('event') or ''

            duration = e.get('duration') or e.get('tiempo_abierto') or e.get('tiempo') or ''

            writer.writerow([date_str, time_str, name, idv, action, duration])

        # Prefix with UTF-8 BOM so Excel on Windows detects UTF-8
        csv_text = output.getvalue()
        return ('\ufeff' + csv_text).encode('utf-8')

    # ---------- API endpoints ----------
    def do_GET(self):
        path = urlparse(self.path).path
        # Endpoint: informar qué backend/contrato está conectado
        if path == '/api/contract':
            try:
                qs = parse_qs(urlparse(self.path).query)
                custom_addr = qs.get('address', [None])[0]
                
                backend = None
                addr = custom_addr or CONTRACT_ADDRESS
                if Prueba8 is not None:
                    backend = 'Prueba8'
                    # Prefer custom address, then CONTRACT_ADDRESS from .env, then module attributes
                    if not addr:
                        addr = getattr(Prueba8, 'contract_address', None) or getattr(getattr(Prueba8, 'contract', None), 'address', None)
                resp = {'backend': backend, 'contract_address': addr, 'custom': custom_addr is not None}
                data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            except Exception as e:
                print('Error in /api/contract:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return
        # Endpoint: listar usuarios (JSON) - uses Prueba8 only
        if path == '/api/users':
            if Prueba8 is None:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Prueba8 backend not available')
                return
            try:
                # Try to get all users from blockchain using new function
                if hasattr(Prueba8, 'obtener_todos_los_usuarios'):
                    result = Prueba8.obtener_todos_los_usuarios()
                else:
                    # Fallback: enumerate using fingerprints
                    result = []
                    try:
                        fps = Prueba8.contract.functions.obtenerTodosLosFingerpints().call()
                        for fingerprint in fps:
                            try:
                                usuario = Prueba8.contract.functions.obtenerUsuarioPorFingerprint(fingerprint).call()
                                # usuario = (id, idFingerprint, nombre, area, puesto, fechaRegistro)
                                parsed = {
                                    'user_id': int(usuario[0]),
                                    'id': int(usuario[0]),
                                    'idFingerprint': usuario[1].hex() if hasattr(usuario[1], 'hex') else str(usuario[1]),
                                    'nombre': usuario[2],
                                    'area': usuario[3],
                                    'puesto': usuario[4],
                                    'fechaRegistro': int(usuario[5])
                                }
                                result.append(parsed)
                            except Exception:
                                continue
                    except Exception as e:
                        print('Error enumerating fingerprints:', e)

                data = json.dumps(result, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            except Exception as e:
                print('Error in /api/users:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return

        # Endpoint: consultar usuario por id
        if path == '/api/user':
            qs = parse_qs(urlparse(self.path).query)
            id_param = qs.get('id', [None])[0]
            if id_param is None:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'Missing id parameter')
                return
            try:
                uid = int(id_param)
            except Exception:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'Invalid id')
                return
            if Prueba8 is None:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Prueba8 backend not available')
                return
            try:
                # First try treating id as device_id mapped in local user_map.json
                user_map_path = os.path.join(DASHBOARD_DIR, 'user_map.json')
                parsed = None
                if os.path.exists(user_map_path):
                    try:
                        with open(user_map_path, 'r', encoding='utf-8') as f:
                            m = json.load(f)
                        fp_hex = m.get(str(uid))
                        if fp_hex:
                            b = Prueba8.w3.to_bytes(hexstr='0x' + fp_hex)
                            usuario = Prueba8.contract.functions.obtenerUsuarioPorFingerprint(b).call()
                            if usuario:
                                parsed = {
                                    'user_id': usuario[0],
                                    'idFingerprint': usuario[1].hex() if hasattr(usuario[1], 'hex') else str(usuario[1]),
                                    'nombre': usuario[2],
                                    'area': usuario[3],
                                    'puesto': usuario[4],
                                    'fechaRegistro': usuario[5]
                                }
                    except Exception:
                        parsed = None

                # If not found via device mapping, try numeric user id via Prueba8.consultar_usuario
                if not parsed:
                    try:
                        usuario = None
                        if hasattr(Prueba8, 'consultar_usuario'):
                            usuario = Prueba8.consultar_usuario(uid)
                        else:
                            # try contract call assuming uid is numeric user id
                            usuario = Prueba8.contract.functions.obtenerUsuario(uid).call()
                        if usuario:
                            parsed = {
                                'user_id': usuario[0],
                                'idFingerprint': usuario[1].hex() if hasattr(usuario[1], 'hex') else str(usuario[1]),
                                'nombre': usuario[2],
                                'area': usuario[3],
                                'puesto': usuario[4],
                                'fechaRegistro': usuario[5]
                            }
                    except Exception:
                        parsed = None

                if not parsed:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'User not found')
                    return

                data = json.dumps(parsed, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            except Exception as e:
                print('Error in /api/user:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return
        # Endpoint: leer historial directamente desde la cadena
        if path.startswith('/api/history/chain'):
            qs = parse_qs(urlparse(self.path).query)
            fmt = qs.get('format', ['json'])[0].lower()
            from_block = qs.get('fromBlock', [None])[0]
            to_block = qs.get('toBlock', ['latest'])[0]

            try:
                if from_block is None or from_block == '':
                    from_block_arg = 0
                else:
                    from_block_arg = int(from_block)
            except Exception:
                from_block_arg = 0

            try:
                if to_block == 'latest':
                    to_block_arg = 'latest'
                else:
                    to_block_arg = int(to_block)
            except Exception:
                to_block_arg = 'latest'

            # Use Prueba8 only
            if Prueba8 is not None:
                try:
                    result = Prueba8.obtener_historial_completo()
                    # Handle tuple return (events, usuarios_activos)
                    if isinstance(result, tuple) and len(result) >= 1:
                        events = result[0] or []
                    else:
                        events = result or []
                except Exception as e:
                    print('Error calling Prueba8.obtener_historial_completo:', e)
                    events = []
            else:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Prueba8 backend not available')
                return

            if fmt == 'csv':
                data = self._events_to_csv_bytes(events)
                self.send_response(200)
                self.send_header('Content-Type', 'text/csv; charset=utf-8')
                self.send_header('Content-Disposition', 'attachment; filename="chain_history.csv"')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            else:
                data = json.dumps(events, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        if path.startswith('/api/history/download'):
            # Params: ?format=csv|json (default json)
            qs = parse_qs(urlparse(self.path).query)
            fmt = qs.get('format', ['json'])[0].lower()

            # Prefer local file
            events = self._load_local_history()
            if not events:
                # try Prueba8 only
                if Prueba8 is not None:
                    try:
                        events = Prueba8.obtener_historial_completo() or []
                    except Exception as e:
                        print('Warning: fallo Prueba8.obtener_historial_completo:', e)
                        events = []

            if fmt == 'csv':
                data = self._events_to_csv_bytes(events)
                self.send_response(200)
                self.send_header('Content-Type', 'text/csv; charset=utf-8')
                self.send_header('Content-Disposition', 'attachment; filename="history_table.csv"')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            else:
                data = json.dumps(events, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Disposition', 'attachment; filename="history_table.json"')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

        # Endpoint: obtener detalles de una credencial
        if path == '/api/credentials/show':
            try:
                qs = parse_qs(urlparse(self.path).query)
                uid = qs.get('uid', [None])[0]
                
                if not uid:
                    self.send_response(400)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'uid parameter required'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                if Prueba8 is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Prueba8 backend not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                # Try to get credential details
                if not hasattr(Prueba8, 'credential_manager') or Prueba8.credential_manager is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Credential system not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                # Call mostrar_detalles_credencial from credential_manager
                try:
                    details = Prueba8.credential_manager.mostrar_detalles_credencial(uid)
                    resp = {'success': True, 'details': details}
                except Exception as e:
                    resp = {'success': False, 'error': str(e)}
                
                data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            except Exception as e:
                print('Error in /api/credentials/show:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return

        # Endpoint: listar todas las credenciales
        if path == '/api/credentials/list':
            try:
                if Prueba8 is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Prueba8 backend not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                # Try to get credential list
                if not hasattr(Prueba8, 'credential_manager') or Prueba8.credential_manager is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Credential system not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                # Call listar_todas_credenciales from credential_manager
                try:
                    credentials = Prueba8.credential_manager.listar_todas_credenciales()
                    resp = {'success': True, 'credentials': credentials}
                except Exception as e:
                    resp = {'success': False, 'error': str(e)}
                
                data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            except Exception as e:
                print('Error in /api/credentials/list:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return

        # Endpoint: obtener imagen QR de una credencial
        if path == '/api/credentials/qr':
            try:
                qs = parse_qs(urlparse(self.path).query)
                uid = qs.get('uid', [None])[0]
                
                if not uid:
                    self.send_response(400)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'uid parameter required'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                if Prueba8 is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Prueba8 backend not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                # Try to get QR image path
                if not hasattr(Prueba8, 'credential_manager') or Prueba8.credential_manager is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Credential system not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                try:
                    import base64
                    # Get QR image path from credential manager
                    qr_path = Prueba8.credential_manager._get_qr_path(int(uid))
                    
                    if not os.path.exists(qr_path):
                        self.send_response(404)
                        self.send_header('Content-Type', 'application/json; charset=utf-8')
                        self.end_headers()
                        self.wfile.write(json.dumps({'error': 'QR image not found for uid'}, ensure_ascii=False).encode('utf-8'))
                        return
                    
                    # Read the image file and return as base64
                    with open(qr_path, 'rb') as f:
                        image_data = f.read()
                    
                    b64_data = base64.b64encode(image_data).decode('utf-8')
                    resp = {
                        'success': True,
                        'uid': uid,
                        'image_base64': b64_data,
                        'image_type': 'image/png'
                    }
                    
                    data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                except Exception as e:
                    resp = {'success': False, 'error': str(e)}
                    data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                    self.send_response(500)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
            except Exception as e:
                print('Error in /api/credentials/qr:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return

        # Endpoint: obtener costos de transacciones
        if path == '/api/transaction-costs':
            try:
                if Prueba8 is None:
                    self.send_response(503)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps({'error': 'Prueba8 backend not available'}, ensure_ascii=False).encode('utf-8'))
                    return
                
                # ...existing code...
                # Try to read the costs JSON file from several possible locations
                try:
                    # Candidate locations (explicit path kept for compatibility)
                    candidates = [
                        os.path.join(DASHBOARD_DIR, 'registro_costos_transacciones.json'),
                        os.path.join(os.path.dirname(__file__), '..', 'Prueba8', 'registro_costos_transacciones.json'),
                    ]
                    # If Prueba8 module is available, also check its package folder
                    try:
                        if Prueba8 is not None and hasattr(Prueba8, '__file__'):
                            pr10_path = os.path.join(os.path.dirname(os.path.abspath(Prueba8.__file__)), 'registro_costos_transacciones.json')
                            candidates.insert(0, pr10_path)
                    except Exception:
                        pass

                    # Resolve and find first existing file
                    costs_file = None
                    for p in candidates:
                        if not p:
                            continue
                        p_abs = os.path.abspath(os.path.expanduser(p))
                        if os.path.exists(p_abs):
                            costs_file = p_abs
                            break

                    if not costs_file:
                        # Not found: return an empty/default response (same behaviour as before)
                        resp = {
                            'success': True,
                            'transacciones': [],
                            'resumen': {
                                'total_eth': 0,
                                'total_usd': 0,
                                'total_mxn': 0,
                                'cantidad_transacciones': 0
                            },
                            'searched_paths': candidates  # helpful for debugging in client
                        }
                        data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/json; charset=utf-8')
                        self.send_header('Content-Length', str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return

                    # Load JSON from the discovered file
                    with open(costs_file, 'r', encoding='utf-8') as f:
                        costs_data = json.load(f)

                    resp = {'success': True, **(costs_data or {})}
                    data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                except Exception as e:
                    resp = {'success': False, 'error': str(e)}
                    data = json.dumps(resp, ensure_ascii=False).encode('utf-8')
                    self.send_response(500)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
            except Exception as e:
                print('Error in /api/transaction-costs:', e)
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'Internal error')
                return

        # Fallback: servir archivos estáticos
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == '/api/history/upload':
            content_type_header = self.headers.get('content-type', '') or ''
            # derive main content type
            if ';' in content_type_header:
                ctype = content_type_header.split(';', 1)[0].strip()
            else:
                ctype = content_type_header.strip()

            length = int(self.headers.get('content-length', 0))
            body = self.rfile.read(length)

            # Si viene JSON raw
            if ctype == 'application/json':
                try:
                    data = json.loads(body.decode('utf-8'))
                    if isinstance(data, dict):
                        # maybe wrapped
                        data = data.get('events') or data.get('data') or data
                    if not isinstance(data, list):
                        raise ValueError('JSON should be a list of events')
                    ok = self._save_local_history(data)
                    if ok:
                        resp = {'ok': True, 'saved': len(data)}
                        self.send_response(200)
                    else:
                        resp = {'ok': False, 'error': 'save_failed'}
                        self.send_response(500)
                except Exception as e:
                    resp = {'ok': False, 'error': str(e)}
                    self.send_response(400)

                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.end_headers()
                self.wfile.write(json.dumps(resp, ensure_ascii=False).encode('utf-8'))
                return

            # Si es multipart/form-data, buscar campo 'file' usando email parser (no cgi)
            if ctype == 'multipart/form-data':
                try:
                    # Build a bytes message with the Content-Type header so the parser can decode parts
                    hdr = ('Content-Type: ' + content_type_header + '\r\n\r\n').encode('utf-8')
                    msg = BytesParser(policy=email_default_policy).parsebytes(hdr + body)
                    # parts are in msg.iter_attachments() or msg.get_payload()
                    parts = list(msg.iter_parts()) if hasattr(msg, 'iter_parts') else msg.get_payload()
                    filedata = None
                    for part in parts:
                        # content-disposition name
                        name = None
                        try:
                            name = part.get_param('name', header='content-disposition')
                        except Exception:
                            pass
                        filename = part.get_filename()
                        if name == 'file' or filename:
                            # get binary payload
                            filedata = part.get_payload(decode=True)
                            break

                    if not filedata:
                        self.send_response(400)
                        self.end_headers()
                        self.wfile.write(b'No file part found')
                        return

                    # intentar parsear como JSON, si falla, intentar CSV
                    try:
                        data = json.loads(filedata.decode('utf-8'))
                    except Exception:
                        try:
                            s = filedata.decode('utf-8').splitlines()
                            reader = csv.DictReader(s)
                            data = []
                            for row in reader:
                                # convertir campos numéricos si es posible
                                for k, v in row.items():
                                    if v is None or v == '':
                                        row[k] = None
                                        continue
                                    if k in ('indice','user_id','timestamp_apertura','timestamp_cierre','tiempo_abierto'):
                                        try:
                                            row[k] = int(v)
                                        except Exception:
                                            try:
                                                row[k] = float(v)
                                            except Exception:
                                                pass
                                data.append(row)
                        except Exception as e:
                            self.send_response(400)
                            self.end_headers()
                            self.wfile.write(b'Invalid file upload')
                            return

                    ok = self._save_local_history(data)
                    if ok:
                        resp = {'ok': True, 'saved': len(data)}
                        self.send_response(200)
                    else:
                        resp = {'ok': False, 'error': 'save_failed'}
                        self.send_response(500)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.end_headers()
                    self.wfile.write(json.dumps(resp, ensure_ascii=False).encode('utf-8'))
                    return
                except Exception as e:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'Invalid multipart data')
                    return

            # Unknown content-type
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'Unsupported content-type for /api/history/upload')
            return

        # Fallback to parent
        return super().do_POST()

if __name__ == '__main__':
    os.chdir(DASHBOARD_DIR)
    
    with socketserver.TCPServer(("", PORT), DashboardHandler) as httpd:
        url = f"http://localhost:{PORT}"
        print(f"🚀 Servidor dashboard corriendo en {url}")
        print(f"📂 Sirviendo desde: {DASHBOARD_DIR}")
        print(f"Presiona Ctrl+C para detener\n")
        
        # Abrir en navegador
        try:
            webbrowser.open(url)
            print(f"✅ Navegador abierto en {url}")
        except:
            print(f"⚠️ No se pudo abrir el navegador automáticamente")
            print(f"Abre manualmente: {url}")
        # If Prueba8 is available, start a lightweight poller that periodically populates the local history
        if Prueba8 is not None:
            try:
                import threading
                def _poller():
                    print('🔁 Prueba8 poller started (will refresh history periodically)')
                    while True:
                        try:
                            evs = Prueba8.obtener_historial_completo() or []
                            if evs:
                                try:
                                    # normalize if Prueba8 returns (list) or (list, users)
                                    if isinstance(evs, tuple) and len(evs) >= 1:
                                        evs_list = evs[0]
                                    else:
                                        evs_list = evs
                                    # Save locally
                                    with open(os.path.join(DASHBOARD_DIR, 'history_table.json'), 'w', encoding='utf-8') as fh:
                                        json.dump(evs_list, fh, indent=2, ensure_ascii=False)
                                except Exception as e:
                                    print('Warning: cannot save history_table.json:', e)
                        except Exception as e:
                            print('Prueba8 poller error:', e)
                        time.sleep(10)

                t = threading.Thread(target=_poller, daemon=True)
                t.start()
            except Exception as e:
                print('Warning: no se pudo iniciar Prueba8 poller:', e)
        # Note: we do not start a Prueba9 watcher — dashboard is Prueba8-only

        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n\nServidor detenido.")
