import pandas as pd
df = pd.read_csv("online-valid.csv")
df['url'].to_csv("online_valid_urls.csv", index=false)
files.download("online_valid_urls.csv")
