from colorama import init , Fore
green = Fore.GREEN
red = Fore.RED
black = Fore.BLACK
white = Fore.WHITE
blue = Fore.BLUE
purple = Fore.MAGENTA
live = Fore.CYAN

print(f"{live}[1] information gathering" " "  f"{purple}[2] network_scanner" " " f"{green}[3] port scanner" " "  f"{blue}[4]subdomain_finder" " " f"{red}[5]web_crawler" f"{white}"+'\n')



a = int(input("select option:"))
if a ==1:
    import whois  
    import requests
    import dns.resolver
    import shodan
    import argparse
    import socket
    d = input("domain:")
    s = input("shodan:")
    o = input("output:")
    
    domain = d
    ip = s
    output = o

    print("[+] getting whois info")
    whois_result = ''

    py = whois.query(domain)
    try:

        whois_result += "name {}".format(py.name) + '\n'
    except:
        pass
    try:

        whois_result +="Registrar {}".format(py.registrar) + '\n'
    except:
        pass
    try:
        whois_result +="registrant {}".format(py.registrant) + '\n'
    except:
        pass
    try:
        whois_result +="creation date {}".format(py.creation_date) + '\n'
    except:
        pass
    try:
        whois_result +="expiration date {}".format(py.expiration_date) + '\n'
    except:
        pass
    try:
        whois_result +="registrant country {}".format(py.registrant_country) + '\n'
    except:
        pass

    print(whois_result)

    #getting dns is info
    dns_result = '' 

    print("[+] getting dns info ")
    try:

        for  a in dns.resolver.resolve(domain , 'A'):
            dns_result += "[+] A record {}".format(a.to_text()) + '\n'
    except:
        pass
    try:

        for  mx in dns.resolver.resolve(domain , 'MX'):
            dns_result += "[+] MX record {}".format(mx.to_text()) + '\n'
    except:
        pass
    try:

        for  ns in dns.resolver.resolve(domain , 'NS'):
            dns_result += "[+] NS record {}".format(ns.to_text()) + '\n'
    except:
        pass
    print(dns_result)


    try:

        print("[+] getting geolocation info ")
        geo_location = ''

        response = requests.request('GET',"https://geolocation-db.com/json/" + socket.gethostbyname(domain)).json()
        geo_location +=("[+] country code: {}".format(response['country_code'])) + '\n'
        geo_location +=("[+] country name: {}".format(response['country_name'])) + '\n'
        geo_location +=("[+] latitude {}: ".format(response['latitude'])) + '\n'
        geo_location +=("[+] longitude {}: ".format(response['longitude'])) + '\n'
        geo_location +=("[+] state {}".format(response['state'])) + '\n'
        print(geo_location)
    except:
        pass

    if (output):
        with open(output,'r+') as file:

            file.write(whois_result)
            file.write(dns_result)
            file.write(geo_location)


if a == 2:
    from scapy.all import *
    from scapy.layers.l2 import ARP,Ether
    import sys

    target_network = input("target:")
    online_clients =  []


    ether = Ether(dst = 'ff:ff:ff:ff:ff:ff')
    arp = ARP(pdst = target_network)

    probe = ether/arp

    result = srp(probe,timeout = 3)

    answered = result[0]

    for send , received in answered:
        online_clients.append({'ip': received.psrc , 'mac': received.hwsrc})

    print("[+] Available hosts:")
    print("IP\t\tMAC")

    for client in online_clients:
        print('[+] {} \t\t{}'.format(client['ip'],client['mac']))



if a == 3:
    import socket
    
    import sys
    import threading
    import queue
    import time
    from colorama import init , Fore
    import os

    init()

    green = Fore.GREEN
    red = Fore.RED


    p = input("domain:")
    t = input("threads:")
    s = input("sport:")
    e = input("endport:")
    domain = socket.gethostbyname(p)



    if not domain:
        print("Please mentioned domain which want you to scan")

    q = queue.Queue()


    def get_banner(port ,s):
        try:
            
            return s.recv(1024).decode()
        except:
            return print("NOT FOUND")

    def process(threads):
        while True:

            port = q.get() 
            s = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            s.settimeout(1)
            con = s.connect_ex((domain,port))
            if not con:
                banner = get_banner(port ,s)
                
                print(f"{green}[+] PORT IS OPEN {port}    {banner}".format(port))
            s.close()
            q.task_done()
            


    start_time = time.time() 

    for i in range(int(t)):
        t =threading.Thread(target=process,args=(i,))
        t.start()


    for j in range(int(s),int(e)+1):
        q.put(j)

    q.join()

    end_time = time.time()

    print("[+] {}".format(end_time - start_time))

    os._exit(1) 


if a == 4:
    import threading
    import sys
    import queue
    import requests
    import argparse



    W = input("wordlist:")
    T = input("thread:")
    F = input("file which you want to save:")
    H = input("host:")
    q = queue.Queue()

    wordlist = open(W , 'r')

    def bruterforcer(tno , words):
        while not q.empty():
            url = q.get()
            try:

                response = requests.get(url,allow_redirects=False)
                if response.status_code == 200:
                    print("[+] SUBDOMAIN FOUND : {}".format(url))
                    with open(F,'a') as f:
                        f.write(url+'\n')
            except:
                pass
            q.task_done()

    for w in wordlist.read().splitlines():
        url = 'https://'+ w + '.' + H 
        q.put(url)

    for i in range(int(T)):
        t =threading.Thread(target=bruterforcer,args=(int(T),i))
        t.start()


    q.join() 

if a == 5:
    from bs4 import BeautifulSoup
    import requests
    import sys
    from urllib.parse import urljoin
    import argparse

    
    P = input("PATH OF FILE WHICH CONTAIN DOMAIN EX:google.com: ")
    O = input("output: ")
    
    content_list = []

    def request(url):
        try:

            response = requests.get(url, allow_redirects=True)
            return response.content
        except:

            return ''
        

    def crawl(url):
        html = request(url)
        soup = BeautifulSoup(html,'html.parser')
        for a in soup.find_all('a' , href=True):
            link = urljoin(url , a['href'])
            if link not in content_list and url in link:
                content_list.append(link)
                print("[+] FOUND THE URL {}".format(link))
                with open(O,'a') as f:
                    f.write(link+'\n')
                crawl(link)


        

    with open(O,'r') as f:
        subdomains = f.read().splitlines()
        for subdomain in subdomains:
            url =  f"https://{subdomain}"
            crawl(url)
