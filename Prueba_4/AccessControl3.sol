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
    
    // Estructura para registrar eventos de acceso
    struct EventoAcceso {
        uint256 userId;
        string nombre;
        uint256 timestampApertura;
        uint256 timestampCierre;
        uint256 tiempoAbierto;      // en segundos
        bool accesoDenegado;
    }
    
    // Mapeo de ID fingerprint a Usuario
    mapping(bytes32 => Usuario) public usuariosPorFingerprint;
    mapping(uint256 => Usuario) public usuariosPorId;
    
    // Array para rastrear todos los fingerprints registrados (para listar)
    bytes32[] public fingerprintsList;
    
    // Array para rastrear eventos de acceso
    EventoAcceso[] public eventosAcceso;
    
    // Contador de usuarios
    uint256 public totalUsuarios;
    
    // Eventos
    event UsuarioRegistrado(uint256 indexed id, bytes32 indexed idFingerprint, string nombre, string area, string puesto);
    event UsuarioEliminado(uint256 indexed id, bytes32 indexed idFingerprint, string nombre);
    event AccesoAbierto(uint256 indexed userId, string nombre, uint256 timestampApertura);
    event AccesoCerrado(uint256 indexed userId, string nombre, uint256 timestampApertura, uint256 timestampCierre, uint256 tiempoAbierto);
    event AccesoDenegado(uint256 timestamp, string razon);
    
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

    // Registrar acceso autorizado (candado ABIERTO)
    function registrarAccesoAbierto(uint256 _userId) public {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        Usuario memory usuario = usuariosPorId[_userId];
        
        emit AccesoAbierto(_userId, usuario.nombre, block.timestamp);
    }

    // Registrar acceso cerrado (candado CERRADO)
    function registrarAccesoCerrado(uint256 _userId, uint256 _timestampApertura, uint256 _tiempoAbierto) public {
        require(usuariosPorId[_userId].existe, "Usuario no existe");
        
        Usuario memory usuario = usuariosPorId[_userId];
        
        // Guardar evento en el array
        EventoAcceso memory evento = EventoAcceso({
            userId: _userId,
            nombre: usuario.nombre,
            timestampApertura: _timestampApertura,
            timestampCierre: block.timestamp,
            tiempoAbierto: _tiempoAbierto,
            accesoDenegado: false
        });
        
        eventosAcceso.push(evento);
        
        emit AccesoCerrado(_userId, usuario.nombre, _timestampApertura, block.timestamp, _tiempoAbierto);
    }

    // Registrar acceso denegado
    function registrarAccesoDenegado(string memory _razon) public {
        emit AccesoDenegado(block.timestamp, _razon);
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
        bool accesoDenegado
    ) {
        require(_index < eventosAcceso.length, "Indice fuera de rango");
        EventoAcceso memory evento = eventosAcceso[_index];
        return (evento.userId, evento.nombre, evento.timestampApertura, evento.timestampCierre, evento.tiempoAbierto, evento.accesoDenegado);
    }
}