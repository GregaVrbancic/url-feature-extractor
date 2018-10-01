import csv

from lib import blacklists

urls = []

with open("urls/custom/phishy/online_valid_urls.csv") as phishy_urls_file:
    spamreader = csv.reader(phishy_urls_file)
    for row in spamreader:
        urls.append(row[0])

with open("urls/custom/legit/2-4_top_categories_urls.csv") as legit_urls_file:
    spamreader = csv.reader(legit_urls_file)
    for row in spamreader:
        urls.append(row[0])


print("Total phishy urls: ", len(urls))

print(urls)

blacklists.google_prefetch_savebrowsing(urls)
