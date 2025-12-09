// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract AccessControl {
    // Estructura para almacenar información del usuario
    struct Usuario {
        uint256 id;                 // ID numérico asignado manualmente (chosen_id)
        bytes32 idFingerprint;      // ID único basado en la huella digital
        string nombre;
        string area;
        string puesto;
        bool existe;
        uint256 fechaRegistro;
    }
    
    // ÚNICA ESTRUCTURA: Evento de acceso con credencial
    struct EventoAcceso {
        uint256 userId;
        string nombre;
        uint256 timestampApertura;
        uint256 timestampCierre;
        uint256 tiempoAbierto;      // en segundos
        bool credencialValida;
    }
    
    // Estructura para acceso denegado
    struct AccesoDenegado {
        uint256 userId;
        string nombre;
        uint256 timestamp;
        string razon;
        bytes32 credentialHash;
    }
    
    // Mapeo de ID fingerprint a Usuario
    mapping(bytes32 => Usuario) public usuariosPorFingerprint;
    mapping(uint256 => Usuario) public usuariosPorId;
    
    // Array para rastrear todos los fingerprints registrados (para listar)
    bytes32[] public fingerprintsList;
    
    // Array para rastrear eventos de acceso (ÚNICO para credenciales)
    EventoAcceso[] public eventosAcceso;
    
    // Array para rastrear accesos denegados
    AccesoDenegado[] public accesosDenegados;
    
    // Contador de usuarios
    uint256 public totalUsuarios;
    
    // Eventos
    event UsuarioRegistrado(uint256 indexed id, bytes32 indexed idFingerprint, string nombre, string area, string puesto);
    event UsuarioEliminado(uint256 indexed id, bytes32 indexed idFingerprint, string nombre);
    event AccesoRegistrado(
        uint256 indexed userId,
        string nombre,
        uint256 timestampApertura,
        uint256 timestampCierre,
        uint256 tiempoAbierto,
        bool credencialValida
    );
    event AccesoDenegadoEvent(
        uint256 indexed userId,
        string nombre,
        uint256 timestamp,
        string razon
    );
    event AccesoConCredencialRegistrado(
        uint256 indexed userId,
        bytes32 credentialHash,
        uint256 timestamp,
        string proofType
    );
    
    // Función para registrar un nuevo usuario
    function registrarUsuario(
        uint256 _id,
        bytes32 _idFingerprint,
        string memory _nombre,
        string memory _area,
        string memory _puesto
    ) public returns (bytes32) {
        require(_idFingerprint != bytes32(0), "El ID fingerprint no puede estar vacio");
        require(bytes(_nombre).length > 0, "El nombre no puede estar vacio");
        require(!usuariosPorId[_id].existe, "El ID ya esta registrado");
        require(!usuariosPorFingerprint[_idFingerprint].existe, "El ID fingerprint ya esta registrado");
        
        // Crear el nuevo usuario
        Usuario memory nuevoUsuario = Usuario({
            id: _id,
            idFingerprint: _idFingerprint,
            nombre: _nombre,
            area: _area,
            puesto: _puesto,
            existe: true,
            fechaRegistro: block.timestamp
        });

        // Guardar en ambos mappings
        usuariosPorId[_id] = nuevoUsuario;
        usuariosPorFingerprint[_idFingerprint] = nuevoUsuario;
        
        // Agregar fingerprint al array de rastreo
        fingerprintsList.push(_idFingerprint);
        
        // Incrementar contador
        totalUsuarios++;
        
        emit UsuarioRegistrado(_id, _idFingerprint, _nombre, _area, _puesto);
        return _idFingerprint;
    }

    // Función para eliminar un usuario por su ID numérico
    function eliminarUsuario(uint256 _id) public {
        require(usuariosPorId[_id].existe, "El usuario no existe");
        
        bytes32 fingerprint = usuariosPorId[_id].idFingerprint;
        string memory nombreUsuario = usuariosPorId[_id].nombre;
        
        // Eliminar de ambos mappings
        delete usuariosPorFingerprint[fingerprint];
        delete usuariosPorId[_id];
        
        // Eliminar del array de rastreo
        for (uint256 i = 0; i < fingerprintsList.length; i++) {
            if (fingerprintsList[i] == fingerprint) {
                fingerprintsList[i] = fingerprintsList[fingerprintsList.length - 1];
                fingerprintsList.pop();
                break;
            }
        }
        
        if (totalUsuarios > 0) {
            totalUsuarios--;
        }
        
        emit UsuarioEliminado(_id, fingerprint, nombreUsuario);
    }

    // Función para verificar acceso mediante fingerprint
    function verificarAcceso(bytes32 _idFingerprint) public view returns (bool, string memory) {
        if (usuariosPorFingerprint[_idFingerprint].existe) {
            return (true, usuariosPorFingerprint[_idFingerprint].nombre);
        } else {
            return (false, "");
        }
    }

    // Registrar acceso exitoso (ÚNICO evento de acceso con credencial)
    function registrarAcceso(
        uint256 _userId,
        uint256 _timestampApertura,
        uint256 _timestampCierre,
        uint256 _tiempoAbierto,
        bool _credencialValida
    ) public {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        Usuario memory usuario = usuariosPorId[_userId];
        
        // Guardar evento en el array
        EventoAcceso memory evento = EventoAcceso({
            userId: _userId,
            nombre: usuario.nombre,
            timestampApertura: _timestampApertura,
            timestampCierre: _timestampCierre,
            tiempoAbierto: _tiempoAbierto,
            credencialValida: _credencialValida
        });
        
        eventosAcceso.push(evento);
        
        emit AccesoRegistrado(
            _userId,
            usuario.nombre,
            _timestampApertura,
            _timestampCierre,
            _tiempoAbierto,
            _credencialValida
        );
    }

    // Registrar acceso denegado por credencial
    function registrarAccesoDenegadoConCredencial(
        uint256 _userId,
        bytes32 _credentialHash,
        string memory _razon
    ) public {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        Usuario memory usuario = usuariosPorId[_userId];
        
        // Guardar acceso denegado
        AccesoDenegado memory accesoDenegado = AccesoDenegado({
            userId: _userId,
            nombre: usuario.nombre,
            timestamp: block.timestamp,
            razon: _razon,
            credentialHash: _credentialHash
        });
        
        accesosDenegados.push(accesoDenegado);
        
        emit AccesoDenegadoEvent(
            _userId,
            usuario.nombre,
            block.timestamp,
            _razon
        );
    }

    // Registrar acceso con credencial válida
    function registrarAccesoConCredencial(
        uint256 _userId,
        bytes32 _credentialHash,
        string memory _proofType
    ) public {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        emit AccesoConCredencialRegistrado(
            _userId,
            _credentialHash,
            block.timestamp,
            _proofType
        );
    }

    // Obtener información del usuario por ID numérico
    function obtenerUsuario(uint256 _id) public view returns (
        uint256 id,
        bytes32 idFingerprint,
        string memory nombre,
        string memory area,
        string memory puesto,
        uint256 fechaRegistro
    ) {
        require(usuariosPorId[_id].existe, "Usuario no existe");
        Usuario memory user = usuariosPorId[_id];
        return (user.id, user.idFingerprint, user.nombre, user.area, user.puesto, user.fechaRegistro);
    }
    
    // Obtener total de usuarios
    function obtenerTotalUsuarios() public view returns (uint256) {
        return totalUsuarios;
    }

    // Verificar si un usuario existe por ID numérico
    function usuarioExiste(uint256 _id) public view returns (bool) {
        return usuariosPorId[_id].existe;
    }
    
    // Obtener lista de todos los fingerprints activos
    function obtenerTodosLosFingerpints() public view returns (bytes32[] memory) {
        return fingerprintsList;
    }
    
    // Obtener usuario por fingerprint
    function obtenerUsuarioPorFingerprint(bytes32 _idFingerprint) public view returns (
        uint256 id,
        bytes32 idFingerprint,
        string memory nombre,
        string memory area,
        string memory puesto,
        uint256 fechaRegistro
    ) {
        require(usuariosPorFingerprint[_idFingerprint].existe, "Usuario no existe");
        Usuario memory user = usuariosPorFingerprint[_idFingerprint];
        return (user.id, user.idFingerprint, user.nombre, user.area, user.puesto, user.fechaRegistro);
    }
    
    // Obtener total de eventos de acceso
    function obtenerTotalEventosAcceso() public view returns (uint256) {
        return eventosAcceso.length;
    }
    
    // Obtener evento de acceso por índice
    function obtenerEventoAcceso(uint256 _index) public view returns (
        uint256 userId,
        string memory nombre,
        uint256 timestampApertura,
        uint256 timestampCierre,
        uint256 tiempoAbierto,
        bool credencialValida
    ) {
        require(_index < eventosAcceso.length, "Indice fuera de rango");
        EventoAcceso memory evento = eventosAcceso[_index];
        return (
            evento.userId,
            evento.nombre,
            evento.timestampApertura,
            evento.timestampCierre,
            evento.tiempoAbierto,
            evento.credencialValida
        );
    }
    
    // Obtener total de accesos denegados
    function obtenerTotalAccesosDenegados() public view returns (uint256) {
        return accesosDenegados.length;
    }
    
    // Obtener acceso denegado por índice
    function obtenerAccesoDenegado(uint256 _index) public view returns (
        uint256 userId,
        string memory nombre,
        uint256 timestamp,
        string memory razon
    ) {
        require(_index < accesosDenegados.length, "Indice fuera de rango");
        AccesoDenegado memory accesoDenegado = accesosDenegados[_index];
        return (
            accesoDenegado.userId,
            accesoDenegado.nombre,
            accesoDenegado.timestamp,
            accesoDenegado.razon
        );
    }
    
    // Obtener eventos de acceso por usuario
    function obtenerEventosUsuario(uint256 _userId) public view returns (EventoAcceso[] memory) {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        // Contar eventos del usuario
        uint256 count = 0;
        for (uint256 i = 0; i < eventosAcceso.length; i++) {
            if (eventosAcceso[i].userId == _userId) {
                count++;
            }
        }
        
        // Crear array de eventos
        EventoAcceso[] memory userEventos = new EventoAcceso[](count);
        uint256 index = 0;
        
        for (uint256 i = 0; i < eventosAcceso.length; i++) {
            if (eventosAcceso[i].userId == _userId) {
                userEventos[index] = eventosAcceso[i];
                index++;
            }
        }
        
        return userEventos;
    }
    
    // Obtener estadísticas de acceso para un usuario
    function obtenerEstadisticasUsuario(uint256 _userId) public view returns (
        uint256 totalAccesos,
        uint256 accesosConcedidos,
        uint256 tiempoTotalAbierto,
        uint256 tiempoPromedio
    ) {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        uint256 total = 0;
        uint256 concedidos = 0;
        uint256 tiempoTotal = 0;
        
        for (uint256 i = 0; i < eventosAcceso.length; i++) {
            if (eventosAcceso[i].userId == _userId) {
                total++;
                if (eventosAcceso[i].credencialValida) {
                    concedidos++;
                }
                tiempoTotal += eventosAcceso[i].tiempoAbierto;
            }
        }
        
        uint256 promedio = total > 0 ? tiempoTotal / total : 0;
        
        return (total, concedidos, tiempoTotal, promedio);
    }
}