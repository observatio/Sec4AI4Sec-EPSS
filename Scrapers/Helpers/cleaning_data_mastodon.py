# Module for cleaning data from Mastodon posts
import json
import os
import pandas as pd

cve_posts = []

# Paths of csv and cse files
base_dir = os.path.dirname(os.path.abspath(__file__))
cve_path = os.path.join(base_dir, 'cve_posts.json')
csv_path = os.path.join(base_dir, 'cve_posts_in_csv.csv')

if os.path.exists(cve_path):
    with open(cve_path, "r", encoding="utf-8") as f:
        cve_posts = json.load(f)


# # Do not run!!!!
# # def duplicate_entry_if_many_cve(cve_list):
# #     # Check if there are multiple CVE entries in the list
# #     for cve in cve_list:
# #         if len(cve['cve']) > 1:
# #             print("Duplicating entries for multiple CVEs...")
# #             # Create a new entry for each CVE
# #             for multiple_cve in cve['cve']:
# #                 new_entry = cve.copy()
# #                 new_entry['cve'] = [multiple_cve]
# #                 cve_posts.append(new_entry)
            
# #             cve_posts.remove(cve)
                
# # for cve in cve_posts:
# #     cve['body'] = remove_emojis(cve['body'])

# # duplicate_entry_if_many_cve(cve_posts)

def add_source(cve_posts):
    # Add "mastodon" to each entry
    print("Adding mastodon as a source to CVE entries...")
    for cve in cve_posts:
        cve['source'] = "mastodon"


def extract_date(cve_posts):
    # Extract the date from the created_at field
    for cve in cve_posts:
        cve['created_at'] = cve['created_at'][:10]

add_source(cve_posts)
extract_date(cve_posts)

with open(cve_path, "w", encoding="utf-8") as f:
    print("Populating with CVE posts...")
    json.dump(cve_posts, f, ensure_ascii=False, indent=2)

df = pd.read_json(cve_path)

# Write results to csv

column_order = ['cve', 'created_at', 'source', 'body']
df.to_csv(csv_path ,columns=column_order, index=False)  
        