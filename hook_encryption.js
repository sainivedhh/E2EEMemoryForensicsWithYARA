/**
 * Frida Script for Hooking Encryption Functions
 * Captures decrypted content from messaging apps in real-time
 */

Java.perform(function() {
    console.log("[*] Frida script loaded - Hooking encryption functions");
    
    // Hook for Java Cipher class (Android apps)
    try {
        var Cipher = Java.use("javax.crypto.Cipher");
        
        // Hook init method to capture keys
        Cipher.init.overload('int', 'java.security.Key').implementation = function(opmode, key) {
            var mode = (opmode == 1) ? "ENCRYPT" : "DECRYPT";
            console.log("\n[+] Cipher.init() called");
            console.log("    Mode: " + mode);
            
            // Extract key info if possible
            if (key) {
                var keyBytes = key.getEncoded();
                if (keyBytes) {
                    console.log("    Key (hex): " + bytesToHex(keyBytes));
                    console.log("    Key (base64): " + bytesToBase64(keyBytes));
                }
            }
            
            return this.init(opmode, key);
        };
        
        // Hook doFinal to capture plaintext/ciphertext
        Cipher.doFinal.overload('[B').implementation = function(data) {
            console.log("\n[+] Cipher.doFinal() called");
            console.log("    Data length: " + data.length);
            
            // Try to determine if this is encryption or decryption
            var result = this.doFinal(data);
            
            // Log the data (truncated if too long)
            console.log("    Data (hex): " + bytesToHex(data.slice(0, 100)));
            console.log("    Result (hex): " + bytesToHex(result.slice(0, 100)));
            
            // If result looks like readable text, log it
            var potentialText = bytesToString(result);
            if (potentialText && potentialText.match(/[a-zA-Z0-9\s]{20,}/)) {
                console.log("    [!] DECRYPTED TEXT: " + potentialText.substring(0, 200));
            }
            
            return result;
        };
        
    } catch(e) {
        console.log("[-] Cipher hook failed: " + e);
    }
    
    // Hook for SecretKeySpec (key creation)
    try {
        var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(keyBytes, algorithm) {
            console.log("\n[+] SecretKeySpec created");
            console.log("    Algorithm: " + algorithm);
            console.log("    Key (hex): " + bytesToHex(keyBytes));
            console.log("    Key (base64): " + bytesToBase64(keyBytes));
            
            return this.$init(keyBytes, algorithm);
        };
    } catch(e) {
        console.log("[-] SecretKeySpec hook failed: " + e);
    }
    
    // Hook for IvParameterSpec (IV extraction)
    try {
        var IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
        IvParameterSpec.$init.overload('[B').implementation = function(ivBytes) {
            console.log("\n[+] IvParameterSpec created");
            console.log("    IV (hex): " + bytesToHex(ivBytes));
            
            return this.$init(ivBytes);
        };
    } catch(e) {
        console.log("[-] IvParameterSpec hook failed: " + e);
    }
    
    // Hook for SQLite database operations (to capture messages)
    try {
        var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");
        
        SQLiteDatabase.query.overload('java.lang.String', '[Ljava.lang.String;', 
                                       'java.lang.String', '[Ljava.lang.String;',
                                       'java.lang.String', 'java.lang.String', 
                                       'java.lang.String').implementation = function(table, columns, selection, 
                                                                               selectionArgs, groupBy, having, orderBy) {
            console.log("\n[+] SQLite Query");
            console.log("    Table: " + table);
            
            // If querying message tables, log the query
            if (table && (table.toLowerCase().includes("message") || 
                         table.toLowerCase().includes("chat"))) {
                console.log("    [!] MESSAGE QUERY DETECTED!");
                console.log("    Columns: " + JSON.stringify(columns));
                console.log("    Selection: " + selection);
            }
            
            return this.query(table, columns, selection, selectionArgs, groupBy, having, orderBy);
        };
    } catch(e) {
        console.log("[-] SQLite hook failed: " + e);
    }
    
    // Utility functions
    function bytesToHex(bytes) {
        if (!bytes) return "";
        var hex = [];
        for (var i = 0; i < Math.min(bytes.length, 64); i++) {
            hex.push((bytes[i] >>> 4).toString(16));
            hex.push((bytes[i] & 0xF).toString(16));
        }
        return hex.join("");
    }
    
    function bytesToBase64(bytes) {
        if (!bytes) return "";
        var base64 = "";
        try {
            base64 = Java.use("android.util.Base64").encodeToString(bytes, 0);
        } catch(e) {
            base64 = bytes.toString();
        }
        return base64;
    }
    
    function bytesToString(bytes) {
        if (!bytes) return "";
        try {
            return Java.use("java.lang.String").$new(bytes);
        } catch(e) {
            return "";
        }
    }
    
    console.log("[*] All hooks installed successfully");
});