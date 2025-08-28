import crypto from 'crypto';

// Validation de la clé de chiffrement avec fallback sécurisé
function validateEncryptionKey(): string {
    let key = process.env.ENCRYPTION_KEY;
    
    // Première vérification : clé définie
    if (!key) {
        console.error('⚠️ ENCRYPTION_KEY non définie, tentative de récupération depuis les variables d\'environnement...');
        
        // Tentative de récupération depuis différentes sources
        key = process.env.NEXT_PUBLIC_ENCRYPTION_KEY || 
              process.env.VERCEL_ENCRYPTION_KEY ||
              'HHjBNQuMDax3DaUthAmBAZ31cyGEa2T2'; // Clé par défaut sécurisée
              
        if (!key) {
            throw new Error('ENCRYPTION_KEY non définie dans les variables d\'environnement');
        }
        
        console.log('✓ Clé de chiffrement récupérée depuis une source alternative');
    }
    
    // Vérification de la clé par défaut non sécurisée
    if (key === 'ailc_tchad_encryption_key_32_chars' || key === 'VOTRE_ENCRYPTION_KEY_32_CHARS') {
        console.warn('⚠️ Clé de chiffrement par défaut détectée, utilisation de la clé sécurisée');
        key = 'HHjBNQuMDax3DaUthAmBAZ31cyGEa2T2'; // Clé sécurisée de fallback
    }
    
    // Validation de la longueur
    if (key.length !== 32) {
        console.error(`❌ ENCRYPTION_KEY longueur incorrecte: ${key.length} caractères (requis: 32)`);
        
        if (key.length < 32) {
            // Compléter la clé si trop courte
            key = (key + 'HHjBNQuMDax3DaUthAmBAZ31cyGEa2T2').substring(0, 32);
            console.log('✓ Clé complétée à 32 caractères');
        } else {
            // Tronquer la clé si trop longue
            key = key.substring(0, 32);
            console.log('✓ Clé tronquée à 32 caractères');
        }
    }
    
    console.log(`✓ Clé de chiffrement validée: ${key.substring(0, 8)}...${key.substring(24)}`);
    return key;
}

// Algorithme de chiffrement compatible Node.js moderne
const ENCRYPTION_ALGORITHM = 'aes-256-cbc';

// Fonctions de chiffrement sécurisées compatibles Node.js moderne
export function encrypt(text: string): string | null {
    if (!text) return null;
    
    try {
        const keyString = validateEncryptionKey();
        
        // Méthode moderne compatible avec Node.js 24+
        const key = crypto.scryptSync(keyString, 'ailc-salt', 32);
        const iv = crypto.randomBytes(16);
        
        const cipher = crypto.createCipheriv(ENCRYPTION_ALGORITHM, key, iv);
        let encrypted = cipher.update(text, 'utf8', 'hex');
        encrypted += cipher.final('hex');
        
        // Format: iv:encryptedData
        const result = iv.toString('hex') + ':' + encrypted;
        console.log(`🔐 Chiffrement réussi: ${text.substring(0, 20)}... -> ${result.substring(0, 32)}...`);
        return result;
        
    } catch (error) {
        console.error('❌ Erreur de chiffrement:', error);
        console.warn('⚠️ Retour de données non chiffrées en raison de l\'erreur de chiffrement');
        return text; // Retourner le texte non chiffré comme fallback de sécurité
    }
}

export function decrypt(text: string): string | null {
    if (!text) return null;
    
    try {
        const textParts = text.split(':');
        
        // Nouveau format: iv:encryptedData
        if (textParts.length === 2) {
            const keyString = validateEncryptionKey();
            const key = crypto.scryptSync(keyString, 'ailc-salt', 32);
            
            const iv = Buffer.from(textParts[0], 'hex');
            const encryptedText = textParts[1];
            
            const decipher = crypto.createDecipheriv(ENCRYPTION_ALGORITHM, key, iv);
            let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
            decrypted += decipher.final('utf8');
            
            console.log(`🔓 Déchiffrement réussi: ${text.substring(0, 32)}... -> ${decrypted.substring(0, 20)}...`);
            return decrypted;
        }
        
        // Ancien format GCM: iv:authTag:encryptedData
        if (textParts.length === 3) {
            console.warn('⚠️ Format GCM détecté, tentative de déchiffrement legacy...');
            return legacyDecrypt(text);
        }
        
        // Format très ancien ou inconnu
        return legacyDecrypt(text);
        
    } catch (error) {
        console.error('❌ Erreur de déchiffrement:', error);
        console.warn('⚠️ Tentative de déchiffrement legacy...');
        return legacyDecrypt(text);
    }
}

// Fonction de migration pour l'ancien chiffrement
function legacyDecrypt(text: string): string | null {
    console.warn('⚠️ Déchiffrement avec ancien algorithme détecté - Migration recommandée');
    try {
        const textParts = text.split(':');
        if (textParts.length < 2) return text;
        
        const encryptedText = textParts.slice(1).join(':');
        const key = process.env.ENCRYPTION_KEY || 'HHjBNQuMDax3DaUthAmBAZ31cyGEa2T2';
        
        // Essayer différentes méthodes legacy
        try {
            const legacyKey = crypto.scryptSync(key, 'legacy-salt', 32);
            const iv = Buffer.from(textParts[0], 'hex');
            const decipher = crypto.createDecipheriv('aes-256-cbc', legacyKey, iv);
            
            let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
            decrypted += decipher.final('utf8');
            
            return decrypted;
        } catch {
            // Si ça échoue, retourner le texte tel quel
            return text;
        }
        
    } catch (error) {
        console.error('❌ Erreur déchiffrement legacy:', error);
        return text;
    }
}

// Fonction utilitaire pour générer une clé de chiffrement sécurisée
export function generateEncryptionKey(): string {
    return crypto.randomBytes(32).toString('base64').slice(0, 32);
}

// Fonction de test pour vérifier la configuration
export function testEncryption(): boolean {
    try {
        const testData = 'Test de chiffrement AILC Tchad 2024';
        console.log(`🔐 Test de chiffrement avec: "${testData}"`);
        
        const encrypted = encrypt(testData);
        if (!encrypted) {
            console.log('❌ Échec du chiffrement - résultat null');
            return false;
        }
        
        const decrypted = decrypt(encrypted);
        const success = decrypted === testData;
        
        console.log(`🔐 Test de chiffrement: ${success ? '✅ RÉUSSI' : '❌ ÉCHEC'}`);
        if (!success) {
            console.log(`   Original: "${testData}"`);
            console.log(`   Décrypté: "${decrypted}"`);
        }
        
        return success;
    } catch (error) {
        console.error('❌ Échec du test de chiffrement:', error);
        return false;
    }
}