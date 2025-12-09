// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
/**
 * @title CertificationRegistry
 * @dev Registro descentralizado de credenciales de capacitación para exoesqueletos
 * 
 * Características:
 * - Almacena solo hashes para privacidad (no datos personales)
 * - Emisores autorizados pueden emitir y revocar certificaciones
 * - Verificación rápida on-chain
 * - Sistema de revocación transparente
 * - Eventos para auditoría completa
 * 
 * Autor: Froylan Cortes-Santacruz
 * Fecha: Noviembre 2025
 */
contract CertificationRegistry {
    
    /**
     * @dev Estructura que representa una certificación
     */
    struct Certification {
        bytes32 credentialHash;      // Hash SHA-256 de la credencial W3C completa
        address issuer;              // Dirección del emisor autorizado
        uint256 issuedAt;           // Timestamp de emisión
        uint256 expiresAt;          // Timestamp de expiración
        bool isRevoked;             // Estado de revocación
        string certType;            // Tipo de certificación (ej: "EXOSKELETON_BASIC")
        string metadata;            // Metadata adicional (opcional, max 256 chars)
    }
    
    /**
     * @dev Información de un emisor autorizado
     */
    struct IssuerInfo {
        string name;                // Nombre del emisor
        bool isActive;              // Estado activo/inactivo
        uint256 totalIssued;        // Total de credenciales emitidas
        uint256 authorizedAt;       // Timestamp de autorización
    }
     /**
     *@dev Variables de Estado.
     */ 
    // Mapeo de hash de credencial a certificación
    mapping(bytes32 => Certification) public certifications;
    
    // Mapeo de emisores autorizados
    mapping(address => IssuerInfo) public issuers;
    
    // Lista de todos los emisores (para iteración)
    address[] public issuerList;
    
    // Administrador del contrato
    address public admin;
    
    // Contador de certificaciones emitidas
    uint256 public totalCertifications;
    
    // Contador de certificaciones activas 
    uint256 public activeCertifications;
    
    // Pausa de emergencia
    bool public paused;
    
    /**
     * @dev Evento emitido cuando se emite una nueva certificación
     */
    event CertificationIssued(
        bytes32 indexed credentialHash,
        address indexed issuer,
        string certType,
        uint256 issuedAt,
        uint256 expiresAt /*Fecha */
    );
    
    /**
     * @dev Evento emitido cuando se revoca una certificación
     */
    event CertificationRevoked(
        bytes32 indexed credentialHash,
        address indexed revokedBy,
        uint256 revokedAt /*Fecha */
    );
    
    /**
     * @dev Evento emitido cuando se autoriza un nuevo emisor
     */
    event IssuerAuthorized(
        address indexed issuer,
        string name,
        uint256 authorizedAt /*Fecha */
    );
    
    /**
     * @dev Evento emitido cuando se revoca la autorización de un emisor
     */
    event IssuerRevoked(
        address indexed issuer,
        uint256 revokedAt /*Fecha */
    );
    
    /**
     * @dev Evento emitido cuando cambia el administrador
     */
    event AdminTransferred(
        address indexed previousAdmin,
        address indexed newAdmin
    );
    
    /**
     * @dev Evento emitido cuando se pausa/despausa el contrato
     */
    event PauseStatusChanged(bool isPaused);
    
    /**
     * @dev Restringe acceso solo al administrador
     */
    modifier onlyAdmin() {
        require(msg.sender == admin, "Only admin can perform this action"); /*Validated */
        _;
    }
    
    /**
     * @dev Restringe acceso solo a emisores autorizados
     */
    modifier onlyAuthorizedIssuer() {
        require(
            issuers[msg.sender].isActive,
            "Only authorized issuers can perform this action"
        );
        _;
    }
    
    /**
     * @dev Verifica que el contrato no esté pausado
     */
    modifier whenNotPaused() {
        require(!paused, "Contract is paused");
        _;
    }
    
    /**
     * @dev Constructor del contrato
     * El deployer se convierte en admin y emisor autorizado automáticamente
     */
    constructor() {
        admin = msg.sender;
        
        // Auto-autorizar al admin como emisor
        issuers[msg.sender] = IssuerInfo({
            name: "Contract Admin",
            isActive: true,
            totalIssued: 0,
            authorizedAt: block.timestamp
        });
        issuerList.push(msg.sender);
        
        emit IssuerAuthorized(msg.sender, "Contract Admin", block.timestamp);
    }
    
    /**
     * @dev Emite una nueva certificación
     * @param _credentialHash Hash SHA-256 de la credencial W3C completa
     * @param _certType Tipo de certificación (ej: "EXOSKELETON_BASIC")
     * @param _validityDays Número de días que la certificación será válida
     * @param _metadata Metadata adicional opcional (max 256 chars)
     */
    function issueCertification(
        bytes32 _credentialHash,
        string memory _certType,
        uint256 _validityDays,
        string memory _metadata
    ) 
        external 
        onlyAuthorizedIssuer 
        whenNotPaused 
    {
        require(_credentialHash != bytes32(0), "Invalid credential hash");
        require(_validityDays > 0, "Validity must be greater than 0");
        require(_validityDays <= 1825, "Validity cannot exceed 5 years"); // Max 5 años
        require(bytes(_certType).length > 0, "Cert type cannot be empty");
        require(bytes(_metadata).length <= 256, "Metadata too long");
        require(
            certifications[_credentialHash].issuedAt == 0,
            "Certification already exists"
        );
        
        uint256 expiresAt = block.timestamp + (_validityDays * 1 days);
        
        certifications[_credentialHash] = Certification({
            credentialHash: _credentialHash,
            issuer: msg.sender,
            issuedAt: block.timestamp,
            expiresAt: expiresAt,
            isRevoked: false,
            certType: _certType,
            metadata: _metadata
        });
        
        // Actualizar contadores
        totalCertifications++;
        activeCertifications++;
        issuers[msg.sender].totalIssued++;
        
        emit CertificationIssued(
            _credentialHash,
            msg.sender,
            _certType,
            block.timestamp,
            expiresAt
        );
    }
    
    /**
     * @dev Verifica si una certificación es válida
     * @param _credentialHash Hash de la credencial a verificar
     * @return isValid True si la credencial existe, no está revocada y no ha expirado
     */
    function verifyCertification(bytes32 _credentialHash)
        external
        view
        returns (bool isValid)
    {
        Certification memory cert = certifications[_credentialHash];
        
        // Verificar que existe, no está revocada y no ha expirado
        return (
            cert.issuedAt > 0 &&
            !cert.isRevoked &&
            cert.expiresAt > block.timestamp
        );
    }
    
    /**
     * @dev Obtiene información completa de una certificación
     * @param _credentialHash Hash de la credencial
     * @return issuer Dirección del emisor
     * @return issuedAt Timestamp de emisión
     * @return expiresAt Timestamp de expiración
     * @return isRevoked Estado de revocación
     * @return certType Tipo de certificación
     * @return isValid Estado de validez actual
     * @return metadata Metadata adicional
     */
    function getCertification(bytes32 _credentialHash)
        external
        view
        returns (
            address issuer,
            uint256 issuedAt,
            uint256 expiresAt,
            bool isRevoked,
            string memory certType,
            bool isValid,
            string memory metadata
        )
    {
        Certification memory cert = certifications[_credentialHash];
        
        bool valid = (
            cert.issuedAt > 0 &&
            !cert.isRevoked &&
            cert.expiresAt > block.timestamp
        );
        
        return (
            cert.issuer,
            cert.issuedAt,
            cert.expiresAt,
            cert.isRevoked,
            cert.certType,
            valid,
            cert.metadata
        );
    }
    /**
     * @dev Revoca una certificación
     * Solo el emisor original o el admin pueden revocar
     * @param _credentialHash Hash de la credencial a revocar
     */
    function revokeCertification(bytes32 _credentialHash)
        external
        whenNotPaused
    {
        Certification storage cert = certifications[_credentialHash];
        
        require(cert.issuedAt > 0, "Certification does not exist");
        require(!cert.isRevoked, "Certification already revoked");
        require(
            cert.issuer == msg.sender || msg.sender == admin,
            "Not authorized to revoke this certification"
        );
        
        cert.isRevoked = true;
        activeCertifications--;
        
        emit CertificationRevoked(_credentialHash, msg.sender, block.timestamp);
    }
    
    /**
     * @dev Revoca múltiples certificaciones en lote
     * @param _credentialHashes Array de hashes a revocar
     */
    function batchRevokeCertifications(bytes32[] calldata _credentialHashes)
        external
        whenNotPaused
    {
        require(_credentialHashes.length > 0, "Empty array");
        require(_credentialHashes.length <= 50, "Batch too large"); // Max 50 por gas
        
        for (uint256 i = 0; i < _credentialHashes.length; i++) {
            Certification storage cert = certifications[_credentialHashes[i]];
            
            if (
                cert.issuedAt > 0 &&
                !cert.isRevoked &&
                (cert.issuer == msg.sender || msg.sender == admin)
            ) {
                cert.isRevoked = true;
                activeCertifications--;
                
                emit CertificationRevoked(
                    _credentialHashes[i],
                    msg.sender,
                    block.timestamp
                );
            }
        }
    }
    
    // =========================================================================
    // FUNCIONES DE BATCH (para el candado)
    // =========================================================================
    
    /**
     * @dev Verifica múltiples certificaciones en batch
     * Útil para el candado que necesita verificar rápidamente
     * @param _credentialHashes Array de hashes a verificar
     * @return results Array de resultados booleanos
     */
    function batchVerify(bytes32[] calldata _credentialHashes)
        external
        view
        returns (bool[] memory results)
    {
        require(_credentialHashes.length > 0, "Empty array");
        require(_credentialHashes.length <= 50, "Batch too large");
        
        results = new bool[](_credentialHashes.length);
        
        for (uint256 i = 0; i < _credentialHashes.length; i++) {
            Certification memory cert = certifications[_credentialHashes[i]];
            results[i] = (
                cert.issuedAt > 0 &&
                !cert.isRevoked &&
                cert.expiresAt > block.timestamp
            );
        }
        
        return results;
    }
    
    // =========================================================================
    // GESTIÓN DE EMISORES
    // =========================================================================
    
    /**
     * @dev Autoriza un nuevo emisor
     * @param _issuer Dirección del emisor
     * @param _name Nombre del emisor
     */
    function authorizeIssuer(address _issuer, string memory _name) 
        external 
        onlyAdmin 
    {
        require(_issuer != address(0), "Invalid issuer address");
        require(bytes(_name).length > 0, "Name cannot be empty");
        require(!issuers[_issuer].isActive, "Issuer already authorized");
        
        // Si es un emisor que fue revocado, reactivarlo
        if (issuers[_issuer].authorizedAt > 0) {
            issuers[_issuer].isActive = true;
        } else {
            // Nuevo emisor
            issuers[_issuer] = IssuerInfo({
                name: _name,
                isActive: true,
                totalIssued: 0,
                authorizedAt: block.timestamp
            });
            issuerList.push(_issuer);
        }
        
        emit IssuerAuthorized(_issuer, _name, block.timestamp);
    }
    
    /**
     * @dev Revoca la autorización de un emisor
     * @param _issuer Dirección del emisor
     */
    function revokeIssuer(address _issuer) 
        external 
        onlyAdmin 
    {
        require(issuers[_issuer].isActive, "Issuer not active");
        require(_issuer != admin, "Cannot revoke admin");
        
        issuers[_issuer].isActive = false;
        
        emit IssuerRevoked(_issuer, block.timestamp);
    }
    
    /**
     * @dev Obtiene información de un emisor
     * @param _issuer Dirección del emisor
     * @return name Nombre del emisor
     * @return isActive Estado activo/inactivo
     * @return totalIssued Total de credenciales emitidas
     * @return authorizedAt Timestamp de autorización
     */
    function getIssuerInfo(address _issuer)
        external
        view
        returns (
            string memory name,
            bool isActive,
            uint256 totalIssued,
            uint256 authorizedAt
        )
    {
        IssuerInfo memory issuer = issuers[_issuer];
        return (
            issuer.name,
            issuer.isActive,
            issuer.totalIssued,
            issuer.authorizedAt
        );
    }
    
    /**
     * @dev Obtiene el número total de emisores registrados
     * @return count Número de emisores
     */
    function getIssuerCount() external view returns (uint256 count) {
        return issuerList.length;
    }
    
    /**
     * @dev Obtiene un emisor por índice
     * @param _index Índice en el array de emisores
     * @return issuer Dirección del emisor
     */
    function getIssuerByIndex(uint256 _index) 
        external 
        view 
        returns (address issuer) 
    {
        require(_index < issuerList.length, "Index out of bounds");
        return issuerList[_index];
    }
    
    // =========================================================================
    // ADMINISTRACIÓN
    // =========================================================================
    
    /**
     * @dev Transfiere la administración del contrato
     * @param _newAdmin Dirección del nuevo administrador
     */
    function transferAdmin(address _newAdmin) external onlyAdmin {
        require(_newAdmin != address(0), "Invalid new admin address");
        require(_newAdmin != admin, "Same admin address");
        
        address previousAdmin = admin;
        admin = _newAdmin;
        
        emit AdminTransferred(previousAdmin, _newAdmin);
    }
    
    /**
     * @dev Pausa el contrato (emergencia)
     */
    function pause() external onlyAdmin {
        require(!paused, "Already paused");
        paused = true;
        emit PauseStatusChanged(true);
    }
    
    /**
     * @dev Despausa el contrato
     */
    function unpause() external onlyAdmin {
        require(paused, "Not paused");
        paused = false;
        emit PauseStatusChanged(false);
    }
    
    // =========================================================================
    // FUNCIONES DE UTILIDAD
    // =========================================================================
    
    /**
     * @dev Obtiene estadísticas generales del contrato
     * @return totalCerts Total de certificaciones emitidas
     * @return activeCerts Certificaciones activas (no revocadas ni expiradas)
     * @return totalIssuers Total de emisores registrados
     * @return isPaused Estado de pausa del contrato
     */
    function getStats()
        external
        view
        returns (
            uint256 totalCerts,
            uint256 activeCerts,
            uint256 totalIssuers,
            bool isPaused
        )
    {
        return (
            totalCertifications,
            activeCertifications,
            issuerList.length,
            paused
        );
    }
    
    /**
     * @dev Verifica si una certificación está expirada
     * @param _credentialHash Hash de la credencial
     * @return result True si está expirada
     */
    function isExpired(bytes32 _credentialHash)
        external
        view
        returns (bool result)
    {
        Certification memory cert = certifications[_credentialHash];
        return (cert.issuedAt > 0 && cert.expiresAt <= block.timestamp);
    }
    
    /**
     * @dev Calcula días restantes hasta expiración
     * @param _credentialHash Hash de la credencial
     * @return daysRemaining Días restantes (0 si expirada o no existe)
     */
    function getDaysUntilExpiration(bytes32 _credentialHash)
        external
        view
        returns (uint256 daysRemaining)
    {
        Certification memory cert = certifications[_credentialHash];
        
        if (cert.issuedAt == 0 || cert.expiresAt <= block.timestamp) {
            return 0;
        }
        
        return (cert.expiresAt - block.timestamp) / 1 days;
    }
}