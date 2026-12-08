import base64, json, requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa
from concurrent.futures import ThreadPoolExecutor, as_completed

def getKeyPemFile(keyNameUrl, token):
    # Fetch the key using the REST API
    headers = {
        "Authorization": f"Bearer {token}"
    }
    key_url = f"{keyNameUrl}/versions?api-version=7.5"
    response = requests.get(key_url, headers=headers)

    # Check if the request was successful
    if response.status_code == 200:
        versions = response.json()
        for version in versions["value"]:
            version_URL = version["kid"]
            response = requests.get(f"{version_URL}/?api-version=7.5", headers=headers)
            if response.status_code == 200:
                key_data = response.json()
                
                # Decode the Base64 URL encoded 'n' and 'e' values
                key_n_b64 = key_data["key"]["n"]
                key_e_b64 = key_data["key"]["e"]
                
                # Decode from Base64 URL to bytes, then to integer
                key_n = int.from_bytes(base64.urlsafe_b64decode(key_n_b64 + '=='), byteorder='big')
                key_e = int.from_bytes(base64.urlsafe_b64decode(key_e_b64 + '=='), byteorder='big')
                
                # Create the RSA public key
                public_numbers = rsa.RSAPublicNumbers(key_e, key_n)
                public_key = public_numbers.public_key(backend=default_backend())
                
                # Convert to PEM format
                pem_data = public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                
                pem_data = pem_data.decode("utf-8")
                ########## Need to Save this data

    else:
        print(f"Failed to retrieve the key. Status code: {response.status_code}")
        print(response.json())
        return False


def KeyVaultKeys(vaultName, token):
    access_token = token["keyvault"]
    headers = {
        "Authorization": f"Bearer {access_token}"
    }
    list_keys_url = f"https://{vaultName}.vault.azure.net/keys/?api-version=7.5"
    allKeys = []

    # Thread pool for concurrent requests
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = []

        # Fetch all keys metadata
        response = requests.get(list_keys_url, headers=headers)
        if response.status_code == 200:
            keys = response.json().get("value", [])
            for data in keys:
                keyNameUrl = data["kid"]
                # Submit a thread for each call to getKeyPemFile
                futures.append(executor.submit(lambda url=keyNameUrl: {"keyName": url.split("/")[-1], 
                                                                      "data": data, 
                                                                      "pem": getKeyPemFile(url, access_token)}))

            # Collect results as they complete
            for future in as_completed(futures):
                result = future.result()
                if result["pem"]:  # Only add if pem data was fetched successfully
                    allKeys.append({
                        result["keyName"]: {
                            "jsonObj": result["data"],
                            "pem": result["pem"]
                        }
                    })

    return allKeys



def fetch_secret_details(secret_url, headers):
    """Fetch details for a single secret."""
    response = requests.get(secret_url, headers=headers)
    if response.status_code == 200:
        return response.json().get("value")
    return None

def keyvaultSecrets(vaultName, token):
    access_token = token["keyvault"]
    headers = {
        "Authorization": f"Bearer {access_token}"
    }
    
    # Base URL for listing secrets
    list_secrets_url = f"https://{vaultName}.vault.azure.net/secrets/?api-version=7.5"
    allSecrets = []
    secrets = []  # Initialize secrets list before the if block

    # Thread pool for concurrent requests
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = []

        # Fetch all secrets metadata
        response = requests.get(list_secrets_url, headers=headers)
        if response.status_code == 200:
            secrets = response.json().get("value", [])
            for secret in secrets:
                secret_id = secret["id"]
                secret_url = f"{secret_id}/?api-version=7.5"
                # Submit a new thread for each secret detail request
                futures.append(executor.submit(fetch_secret_details, secret_url, headers))

        # Collect results as they complete
        for future, secret in zip(as_completed(futures), secrets):
            secret_value = future.result()
            if secret_value is not None:
                secret_name = secret["id"].split("/")[-1]
                allSecrets.append({secret_name: secret_value})

    return allSecrets


def fetch_certificate_details(cert_url, headers):
    """Fetch details for a single certificate."""
    response = requests.get(cert_url, headers=headers)
    if response.status_code == 200:
        return response.json()
    return None

def keyvaultCertificates(vaultName, token):
    access_token = token["keyvault"]
    headers = {
        "Authorization": f"Bearer {access_token}"
    }
    
    # Define URLs for active and deleted certificates
    active_url = f"https://{vaultName}.vault.azure.net/certificates/?api-version=7.0&maxresults=25&includePending=true&includeSubjectNameAndSan=true"
    deleted_url = f"https://{vaultName}.vault.azure.net/deletedcertificates?includePending=true&api-version=7.5"
    
    # Initialize dictionaries to store certificates
    allCerts = {"active": [], "deleted": []}

    # Thread pool for concurrent requests
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = []

        # Fetch active certificates
        response = requests.get(active_url, headers=headers)
        if response.status_code == 200:
            certificates = response.json().get("value", [])
            for certificate in certificates:
                cert_id = certificate["id"]
                cert_url = f"{cert_id}/?api-version=7.5&maxresults=25"
                # Submit a new thread for each certificate detail request
                futures.append(executor.submit(fetch_certificate_details, cert_url, headers))
        
        # Fetch deleted certificates
        response = requests.get(deleted_url, headers=headers)
        if response.status_code == 200:
            certificates = response.json().get("value", [])
            for certificate in certificates:
                cert_id = certificate["recoveryId"]
                cert_url = f"{cert_id}/?api-version=7.5&maxresults=999"
                # Submit a new thread for each deleted certificate detail request
                futures.append(executor.submit(fetch_certificate_details, cert_url, headers))
        
        # Collect results as they complete
        for future in as_completed(futures):
            cert_details = future.result()
            if cert_details:
                if "recoveryId" in cert_details:
                    allCerts["deleted"].append(cert_details)
                else:
                    allCerts["active"].append(cert_details)

    return allCerts



