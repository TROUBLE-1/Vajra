import requests, json, threading
from vajra.azure.monitoring.alerts.aad import *
from time import sleep

graph = "https://graph.microsoft.com/v1.0"
aad = "https://graph.windows.net"
arm = "https://management.azure.com/"

sign_ins = None
directory_audits = None
non_interactive_user_logs = None
service_principal_sign_in_logs = None
managed_identity_sign_in_logs = None
sign_ins_provisioning = None

def rest_api(method, url, access_token, headers=None, data=None):
    if headers is None:
        headers = {}
    headers["Authorization"] = "Bearer {access_token}".format(access_token=access_token)

    # Send the API request
    if method == "POST":
        response = requests.post(url, headers=headers, json=data)
    elif method == "GET":
        response = requests.get(url, headers=headers)
    elif method == "PUT":
        response = requests.put(url, headers=headers, json=data)
    elif method == "DELETE":
        response = requests.delete(url, headers=headers)
    else:
        raise ValueError("Invalid method: {}".format(method))

    # Return the API response
    return response

def json_output(response):

    return json.dumps(response)

class azureAD_monitoring():
    
    def get_token_by_resource(tenant_id, username, password, resource):
        URL = f"https://login.microsoft.com/{tenant_id}/oauth2/token"
        DATA = {"resource": resource, 
                "client_id": "1b730954-1685-4b74-9bfd-dac224a7b894", 
                "grant_type": "password", 
                "username": username, 
                "password": password}

        response = requests.post(URL, data=DATA)
        return response.json()["access_token"]
    
    def get_token(tenant_id, username, password):
        aadGraph_token = azureAD_monitoring.get_token_by_resource(tenant_id, username, password, "https://graph.windows.net")
        ms_Graph_token = azureAD_monitoring.get_token_by_resource(tenant_id, username, password, "https://graph.microsoft.com")
        arm_token = azureAD_monitoring.get_token_by_resource(tenant_id, username, password, "https://management.azure.com")
        
        
        tokens = {
            "ms_Graph_token": ms_Graph_token,
            "aadGraph_token": aadGraph_token,
            "arm_token": arm_token
            }

        return tokens

    def sign_ins_logs(access_token, top=100):
        # Send the API request
        response = rest_api("GET", f"{graph}/auditLogs/signIns?$top={top}", access_token)

        # Get the sign-in logs
        global sign_ins
        sign_ins = response.json()["value"]
        
        return json_output(sign_ins)

    def directory_audits_logs(access_token, top=100):
        # Send the API request
        response = rest_api("GET", f"{graph}/auditLogs/directoryAudits?$top={top}", access_token)

        # Get the directory audit logs
        global directory_audits
        directory_audits = response.json()["value"]

        return json_output(directory_audits)

    def non_interactive_user_logs(access_token, tenant_id, top=100):
        # Send the API request
        url = f"{aad}/{tenant_id}/activities/getSummarizedNonInteractiveSignIns(aggregationWindow='1h')?$top={top}&$orderby=createdDateTime%20desc&source=kds"
        response = rest_api("GET", url, access_token, headers=None)

        # Get the directory audit logs
        global non_interactive_user_logs
        non_interactive_user_logs = response.json()["value"]

        return json_output(non_interactive_user_logs)

    def service_principal_sign_in_logs(access_token, tenant_id, top=100):
        # Send the API request
        url = f"{aad}/{tenant_id}/activities/getSummarizedServicePrincipalSignIns(aggregationWindow='1h')?$top={top}&$orderby=createdDateTime%20desc&source=kds"
        response = rest_api("GET", url, access_token, headers=None)

        # Get the directory audit logs\
        global service_principal_sign_in_logs
        service_principal_sign_in_logs = response.json()["value"]

        return json_output(service_principal_sign_in_logs)

    def managed_identity_sign_in_logs(access_token, tenant_id, top=100):
        # Send the API request
        url = f"{aad}/{tenant_id}/activities/getSummarizedMSISignIns(aggregationWindow='1h')?$top={top}&$orderby=createdDateTime%20desc&source=kds"
        response = rest_api("GET", url, access_token, headers=None)

        # Get the directory audit logs
        global managed_identity_sign_in_logs
        managed_identity_sign_in_logs = response.json()["value"]

        return json_output(managed_identity_sign_in_logs)    

    def provisioning_logs(access_token, top=100):
        # Send the API request
        response = rest_api("GET", f"{graph}/auditLogs/provisioning?$top={top}&$orderby=activityDateTime%20desc", access_token)

        # Get the sign-in logs
        global sign_ins_provisioning
        sign_ins_provisioning = response.json()["value"]

        return json_output(sign_ins_provisioning)

    def adfs_signin_logs(access_token, top=10): # under process need to fix
        # Send the API request
        #response = rest_api("GET", f"{arm}/subscriptions/b2388f5d-51b0-48fe-ae60-cd61e51a018c/providers/microsoft.aadiam/diagnosticSettingsCategories?api-version=2017-05-01-preview", access_token)
        response = rest_api("GET", f"{arm}/subscriptions/b2388f5d-51b0-48fe-ae60-cd61e51a018c/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview", access_token)
        print(response.text);
        return
        # Get the sign-in logs
        sign_ins = response.json()["value"]

        return json_output(sign_ins)    



def startAzureAdMonitoring(tenant_id, username, password, logType):
    tokens = azureAD_monitoring.get_token(tenant_id, username, password)
    if logType == "signinlogs":
        sign_ins_logs = azureAD_monitoring.sign_ins_logs(tokens["ms_Graph_token"])
        return sign_ins_logs
    
    if logType == "noninteractiveuserlogs":
        non_interactive_user_logs = azureAD_monitoring.non_interactive_user_logs(tokens["aadGraph_token"], tenant_id)
        return non_interactive_user_logs
    
    if logType == "serviceprincipalsigninlogs":
        service_principal_sign_in_logs = azureAD_monitoring.service_principal_sign_in_logs(tokens["aadGraph_token"], tenant_id)
        return service_principal_sign_in_logs
    
    if logType == "managedidentitysigninlogs":
        managed_identity_sign_in_logs = azureAD_monitoring.managed_identity_sign_in_logs(tokens["aadGraph_token"], tenant_id)
        return managed_identity_sign_in_logs

    if logType == "directoryauditlogs":
        directory_audit_logs = azureAD_monitoring.directory_audits_logs(tokens["ms_Graph_token"])
        return directory_audit_logs

    
    # Provision Logs
    provisioning_logs = azureAD_monitoring.provisioning_logs(tokens["ms_Graph_token"])
    if logType == "all":
        p1 = threading.Thread(target=azureAD_monitoring.sign_ins_logs, args=(tokens["ms_Graph_token"],))
        p2 = threading.Thread(target=azureAD_monitoring.non_interactive_user_logs, args=(tokens["aadGraph_token"], tenant_id,))
        p3 = threading.Thread(target=azureAD_monitoring.service_principal_sign_in_logs , args=(tokens["aadGraph_token"], tenant_id))
        p4 = threading.Thread(target=azureAD_monitoring.managed_identity_sign_in_logs, args=(tokens["aadGraph_token"], tenant_id))
        p5 = threading.Thread(target=azureAD_monitoring.directory_audits_logs, args=(tokens["ms_Graph_token"],))
        p1.start();p2.start();p3.start();p4.start();p5.start()
        p1.join();p2.join();p3.join();p4.join();p5.join()

        data = {"sign_ins":sign_ins,
                "directory_audits":directory_audits,
                "non_interactive_user_logs":non_interactive_user_logs,
                "service_principal_sign_in_logs":service_principal_sign_in_logs,
                "managed_identity_sign_in_logs":managed_identity_sign_in_logs,
                "sign_ins_provisioning":sign_ins_provisioning}
        return (data)

#start(tenant_id, username, password)

    #adfs_signin_logs = azureAD_monitoring.adfs_signin_logs(tokens["arm_token"]) # pending


# Replace with your Azure client ID, client secret, and tenant ID


def get_token(tenant_id, username, password):
        aadGraph_token = azureAD_monitoring.get_token_by_resource(tenant_id, username, password, "https://graph.windows.net")
        ms_Graph_token = azureAD_monitoring.get_token_by_resource(tenant_id, username, password, "https://graph.microsoft.com")
        arm_token = azureAD_monitoring.get_token_by_resource(tenant_id, username, password, "https://management.azure.com")
        
        
        tokens = {
            "ms_Graph_token": ms_Graph_token,
            "aadGraph_token": aadGraph_token,
            "arm_token": arm_token
            }

        return tokens


# def sign_ins_logsAlerts(uuid, tenant_id, username, password):
#     tokens = azureAD_monitoring.get_token(tenant_id, username, password)
#     sign_ins_logs = azureAD_monitoring.sign_ins_logs(tokens["ms_Graph_token"], top=999)
#     loginCheck_multiLogins(json.loads(sign_ins_logs), uuid, username)

# class sign_ins_logsAlerts_start:
#     def __init__(self, uuid, tenant_id, username, password):
#         self.flag = False
#         self.thread = threading.Thread(target=self.run, args=(uuid, tenant_id, username, password))

#     def run(self, uuid, tenant_id, username, password):
#         while True:
#             if self.flag:
#                 sign_ins_logsAlerts(uuid, tenant_id, username, password)
#                 sleep(10)
#             else:
#                 break

#     def start(self):
#         self.flag = True
#         self.thread.start()

#     def stop(self):
#         self.flag = False
#         self.thread.join()

# worker = False
# def sign_ins_logsAlertStart(uuid, tenant_id, username, password):
#     # Usage
#     #sign_ins_logsAlerts(uuid, tenant_id, username, password)
    
#     global worker
#     worker = sign_ins_logsAlerts_start(uuid, tenant_id, username, password)
#     worker.start()

# def sign_ins_logsAlerts_stop():
#     worker.stop()
