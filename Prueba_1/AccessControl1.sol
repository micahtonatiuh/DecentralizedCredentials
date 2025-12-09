// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract AccessControl {
    // Estructura para almacenar información del usuario
    struct Usuario {
        bytes32 idFingerprint;      // ID único basado en la huella digital
        string nombre;
        string area;
        string puesto;
        bool existe;
        uint256 fechaRegistro;
    }
    
    // Mapeo de ID fingerprint a Usuario
    mapping(bytes32 => Usuario) public usuarios;
    
    // Contador de usuarios
    uint256 public totalUsuarios;
    
    // Eventos
    event UsuarioRegistrado(bytes32 indexed idFingerprint, string nombre, string area, string puesto);
    event UsuarioEliminado(bytes32 indexed idFingerprint, string nombre);
    event AccesoAutorizado(bytes32 indexed idFingerprint, string nombre, uint256 timestamp);
    event AccesoDenegado(uint256 timestamp);
    
    // Función para registrar un nuevo usuario
    function registrarUsuario(
        bytes32 _idFingerprint,
        string memory _nombre,
        string memory _area,
        string memory _puesto
    ) public returns (bytes32) {
        require(_idFingerprint != bytes32(0), "El ID fingerprint no puede estar vacio");
        require(bytes(_nombre).length > 0, "El nombre no puede estar vacio");
        require(!usuarios[_idFingerprint].existe, "El ID fingerprint ya esta registrado");
        
        // Crear el nuevo usuario
        usuarios[_idFingerprint] = Usuario({
            idFingerprint: _idFingerprint,
            nombre: _nombre,
            area: _area,
            puesto: _puesto,
            existe: true,
            fechaRegistro: block.timestamp
        });
        
        // Incrementar contador
        totalUsuarios++;
        
        emit UsuarioRegistrado(_idFingerprint, _nombre, _area, _puesto);
        return _idFingerprint;
    }
    
    // Función para eliminar un usuario por su ID fingerprint
    function eliminarUsuario(bytes32 _idFingerprint) public {
        require(usuarios[_idFingerprint].existe, "El usuario no existe");
        
        string memory nombreUsuario = usuarios[_idFingerprint].nombre;
        
        delete usuarios[_idFingerprint];
        
        if (totalUsuarios > 0) {
            totalUsuarios--;
        }
        
        emit UsuarioEliminado(_idFingerprint, nombreUsuario);
    }
    
    // Función para verificar acceso mediante fingerprint
    function verificarAcceso(bytes32 _idFingerprint) public view returns (bool, string memory) {
        if (usuarios[_idFingerprint].existe) {
            return (true, usuarios[_idFingerprint].nombre);
        } else {
            return (false, "");
        }
    }
    
    // Registrar acceso autorizado
    function registrarAccesoAutorizado(bytes32 _idFingerprint) public {
        require(usuarios[_idFingerprint].existe, "Usuario no existe");
        emit AccesoAutorizado(_idFingerprint, usuarios[_idFingerprint].nombre, block.timestamp);
    }
    
    // Registrar acceso denegado
    function registrarAccesoDenegado() public {
        emit AccesoDenegado(block.timestamp);
    }
    
    // Obtener información del usuario por fingerprint
    function obtenerUsuario(bytes32 _idFingerprint) public view returns (
        bytes32 idFingerprint,
        string memory nombre,
        string memory area,
        string memory puesto,
        uint256 fechaRegistro
    ) {
        require(usuarios[_idFingerprint].existe, "Usuario no existe");
        Usuario memory user = usuarios[_idFingerprint];
        return (user.idFingerprint, user.nombre, user.area, user.puesto, user.fechaRegistro);
    }
    
    // Obtener total de usuarios
    function obtenerTotalUsuarios() public view returns (uint256) {
        return totalUsuarios;
    }
    
    // Verificar si existe un usuario por fingerprint
    function usuarioExiste(bytes32 _idFingerprint) public view returns (bool) {
        return usuarios[_idFingerprint].existe;
    }
}
