from datetime import datetime, timedelta
import requests, json
from vajra import db
from vajra.models import azureMonitoringAlerts
from vajra.functions import *
from time import sleep
import threading

def loginCheck_multiLogins(logs, uuid, username):
    results_1 = {}
    results_2 = {}
    results_3 = {}
    results = []
# Log 1 -----------------------------------------------------------------------------------------------------------
    for log in logs:
        user = log["userPrincipalName"]
        if user == username:
            continue
        # check if user has logged in more than 10 times in 1 minute
        if user in results_1:
            if results_1[user]["login_count"] >= 10:
                continue
            time_diff = datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ") - results_1[user]["last_login_time"]
            if time_diff <= timedelta(minutes=1):
                results_1[user]["login_count"] += 1
                results_1[user]["log_id"] = log["id"]
                results_1[user]["data"]  = log
                results_1[user]["last_login_time"] = datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ")
            else:
                results_1[user]["login_count"] = 1
                results_1[user]["last_login_time"] = datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ")

        else:
            results_1[user] = {"login_count": 1, "last_login_time": datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ"), "log_id":"", "data":""}
# Log 2 -----------------------------------------------------------------------------------------------------------
    for log in logs:
        user = log["userPrincipalName"]
        location = log["location"]["city"]
        # check if user has logged in with different location in 10 minute
        if user in results_2:
            if results_2[user]["location"] != location:
                results_2[user]["location_previous"] = location
                results_2[user]["ipAddress_previous"] = log["ipAddress"]
                if results_2[user]["location_count"] >= 1:
                    continue
                time_diff = datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ") - results_2[user]["last_location_time"]
                if time_diff <= timedelta(minutes=10):
                    results_2[user]["location_count"] += 1
                    results_2[user]["log_id"] = log["id"]
                    results_2[user]["data"]  = log
                else:
                    results_2[user]["location_count"] = 1
                    results_2[user]["last_location_time"] = datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ")
                    results_2[user]["location"] = location
            else:
                results_2[user]["location"] = location
                results_2[user]["last_location_time"] = datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ")
                results_2[user]["location_count"] = 0
        else:
            results_2[user] = {"location": location, "ipAddress":log["ipAddress"],"last_location_time": datetime.strptime(log["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ"), "location_count": 0, "log_id":"","data":""}
# Log 3 -----------------------------------------------------------------------------------------------------------
    
    for data in logs:
        user = data["userPrincipalName"]
        
        if user == username:
            continue
        # check if user has logged in with different device in 10 min
        login_time = data['createdDateTime']
        os = data['deviceDetail']['operatingSystem']
        ip = data["ipAddress"]

        if user not in results_3:
            results_3[user] = {'login_time': login_time, 'os': os,"log_id":data["id"] ,"os_change":False, "change_count":0,"ipaddress":ip}
        else:
            last_login_time = results_3[user]['login_time']
            last_os = results_3[user]['os']
            results_3[user]['previous_ipaddress'] = results_3[user]['ipaddress']
            results_3[user]['last_log_id'] = results_3[user]['log_id']
            
            if os != last_os:
                
                time_diff = datetime.strptime(login_time, "%Y-%m-%dT%H:%M:%SZ") - datetime.strptime(last_login_time, "%Y-%m-%dT%H:%M:%SZ")
                
                if time_diff <= timedelta(minutes=10):
                    if results_3[user]["os_change"] == True:
                        results_3[user]["change_count"] += 1

                    results_3[user]["os_change"] = True
                    results_3[user]["from_os"] = last_os
                    results_3[user]["to_os"] = os
                    results_3[user]["data"] = data
                    results_3[user]["log_id"] = data["id"]

            results_3[user]["login_time"] = login_time
            results_3[user]["os"] = os
            results_3[user]['previous_ipaddress'] = data["ipAddress"]
    
            

# End -----------------------------------------------
    results_1 = json.loads(json.dumps(results_1, indent=4, sort_keys=True, default=str))
    results_2 = json.loads(json.dumps(results_2, indent=4, sort_keys=True, default=str))
    results_3 = json.loads(json.dumps(results_3, indent=4, sort_keys=True, default=str))
    #print(json.dumps(results_3, indent=4, sort_keys=True, default=str))

    for user in results_1:
        if results_1[user]["login_count"] >= 10:
            msg = f"User {user} has logged in more than 10 times in 1 minute."
            check = azureMonitoringAlerts.query.filter_by(uuid=uuid,logId=results_1[user]["log_id"],message=msg ).first()
            if check == None:
                log1 = azureMonitoringAlerts(uuid=uuid, 
                    username=user, 
                    message=msg, 
                    data=str(results_1[user]["data"]), 
                    time=results_1[user]["last_login_time"],
                    logId=results_1[user]["log_id"]
                )
                db.session.add(log1)
                print(f"User {user} has logged in more than 10 times in 1 minute.")
    for user in results_2:    
        if results_2[user]["location_count"] >= 1:
            msg = f"User {user} has logged in from different location in 10 minute. " + results_2[user]["location_previous"] + " to " + results_2[user]["location"]
            check = azureMonitoringAlerts.query.filter_by(uuid=uuid,logId=results_2[user]["log_id"],message=msg ).first()
            if check == None:
                log2 = azureMonitoringAlerts(uuid=uuid, 
                    username=user, 
                    message=msg, 
                    data=str(results_2[user]["data"]), 
                    time=results_2[user]["last_location_time"],
                    logId=results_2[user]["log_id"],
                    ipAddress=results_2[user]["ipAddress"],
                    ipAddress_previous=results_2[user]["ipAddress_previous"]
                )
                db.session.add(log2)
                print(f"User {user} has logged in from different location in 10 minute. ")
    for user in results_3:    
        if results_3[user]["os_change"] == True:
            
            msg = f"User {user} has logged in from different device in 10 minute. " + results_3[user]["from_os"] + " to " + results_3[user]["to_os"]
            check = azureMonitoringAlerts.query.filter_by(uuid=uuid,logId=results_3[user]["log_id"],message=msg ).first()

            if check == None:
                log2 = azureMonitoringAlerts(uuid=uuid, 
                    username=user, 
                    message=msg, 
                    data=str(results_3[user]["data"]), 
                    time=results_3[user]["login_time"],
                    logId=results_3[user]["log_id"],
                    ipAddress=results_3[user]["ipaddress"],
                    ipAddress_previous=results_3[user]["previous_ipaddress"]
                )
                db.session.add(log2)
                print(f"User {user} has logged in from different device in 10 minute. " + results_3[user]["from_os"] + " to " + results_3[user]["to_os"])
   
    db.session.commit()



def getsign_ins_logs(access_token, start_time,end_time):
    graph = "https://graph.microsoft.com/v1.0"
    filters = f"api-version=beta&$filter=(createdDateTime ge {start_time} and createdDateTime lt {end_time})&$top=999&$orderby=createdDateTime asc"
    url = f"{graph}/auditLogs/signIns?{filters}"

    # Send the API request
    response = rest_api("GET", url, access_token)
    
    # Get the sign-in logs
    global sign_ins
    sign_ins = response.json()["value"]
    
    return sign_ins


def sign_ins_logsAlerts(uuid, tenant_id, username, password, token, start_time,end_time):

    if check_expired(token) == False:
        token = get_token(tenant_id, username, password)["ms_Graph_token"]

    sign_ins_logs = getsign_ins_logs(token, start_time,end_time)
    loginCheck_multiLogins(sign_ins_logs, uuid, username)
    

class sign_ins_logsAlerts_start:
    def __init__(self, uuid, tenant_id, username, password, token):
        self.flag = False
        self.thread = threading.Thread(target=self.run, args=(uuid, tenant_id, username, password, token))

    def run(self, uuid, tenant_id, username, password, token):
        while True:
            if self.flag:
                current_time = datetime.utcnow()
                start = current_time
                end = current_time - timedelta(minutes=60)
                end_time = start.isoformat() + 'Z'
                start_time = end.isoformat() + 'Z'
                
                sign_ins_logsAlerts(uuid, tenant_id, username, password, token, start_time,end_time)
                sleep(10)
            else:
                break

    def start(self):
        self.flag = True
        self.thread.start()

    def stop(self):
        self.flag = False
        self.thread.join()

worker = False
def sign_ins_logsAlertStart(uuid, tenant_id, username, password):
    # Usage    
    global worker
    token = get_token(tenant_id, username, password)["ms_Graph_token"]
    worker = sign_ins_logsAlerts_start(uuid, tenant_id, username, password, token)
    worker.start()

def sign_ins_logsAlerts_stop():
    worker.stop()
