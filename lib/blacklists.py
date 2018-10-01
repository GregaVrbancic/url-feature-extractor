import os
import csv

import configparser
import requests
import json

config = configparser.ConfigParser()
config.read('config.ini')


def google_safebrowsing(url):
    if os.path.isfile("lib/files/savebrowsing_urls.csv"):
        savebrowsing_urls = []

        with open("urls/custom/phishy/online_valid_urls.csv") as load_file:
            spamreader = csv.reader(load_file)
            for row in spamreader:
                savebrowsing_urls.append(row[0])
        
        return url in savebrowsing_urls

    else:
        client_id = config.get('safebrowsing', 'client_id')
        version = config.get('safebrowsing', 'version')
        api_key = config.get('safebrowsing', 'api_key')
        platform_types = ['ANY_PLATFORM']
        threat_types = ['THREAT_TYPE_UNSPECIFIED',
                        'MALWARE', 'SOCIAL_ENGINEERING',
                        'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION']
        threat_entry_types = ['URL']
        api_url = 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=%s' % (api_key)
        threat_entries = [{'url': url}]
        payload = {
            'client': {
                'clientId': client_id,
                'clientVersion': version
            },
            'threatInfo': {
                'threatTypes': threat_types,
                'platformTypes': platform_types,
                'threatEntryTypes': threat_entry_types,
                'threatEntries': threat_entries
            }
        }
        headers = {'content-type': 'application/json'}
        try:
            response = requests.post(api_url, headers=headers, json=payload).json().get('matches', None)
            if response is not None:
                return True
            else:
                return False
        except Exception:
            return '?'

def google_prefetch_savebrowsing(urls):
    client_id = config.get('safebrowsing', 'client_id')
    version = config.get('safebrowsing', 'version')
    api_key = config.get('safebrowsing', 'api_key')
    platform_types = ['ANY_PLATFORM']
    threat_types = ['THREAT_TYPE_UNSPECIFIED',
                    'MALWARE', 'SOCIAL_ENGINEERING',
                    'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION']
    threat_entry_types = ['URL']
    api_url = 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=%s' % (api_key)

    stored_urls = 'lib/files/savebrowsing_urls.csv'
    try:
        os.remove(stored_urls)
    except OSError:
        pass
    
    n = 500 # this is the max supported number of urls send in one request
    url_chunks = create_chunks_gsb(urls, n)
    
    threat_urls = []

    for chunk in url_chunks:
        threat_entries = create_threat_entries_list(chunk)

        payload = {
            'client': {
                'clientId': client_id,
                'clientVersion': version
            },
            'threatInfo': {
                'threatTypes': threat_types,
                'platformTypes': platform_types,
                'threatEntryTypes': threat_entry_types,
                'threatEntries': threat_entries
            }
        }
        headers = {'content-type': 'application/json'}

        try:
            response = requests.post(api_url, headers=headers, json=payload).json().get('matches', None)
            # print("RESPONSE: ", response)
            if response is not None:
                for match in response:
                    # print(match['threat']['url'])
                    threat_urls.append(match['threat']['url'])
        except Exception:
            print("Exception occoured!!!")
            pass
    
    with open(stored_urls, "w") as outfile:
        writer = csv.writer(outfile, lineterminator="\n")
        for url in threat_urls:
            writer.writerow([url])


def create_chunks_gsb(list, n):
    for i in range(0, len(list), n):
        yield list[i:i+n]


def create_threat_entries_list(urls):
    threat_entries_list = []

    for url in urls:
        threat_entries_list.append({'url': url})
    
    return threat_entries_list


def phishtank(url):
    with open('lib/files/database_phishtank.json') as db:
        data = json.load(db)
    for d in data:
        if (url == d['url']):
            return True
    return False


def wot(url):
    api_key = config.get('wot', 'api_key')
    api_url = 'http://api.mywot.com/0.4/public_link_json2'
    try:
        response = requests.get(api_url, params={'hosts': url, 'key': api_key}).json()
        return any('blacklists' in val for val in response.values())
    except Exception:
        return False
