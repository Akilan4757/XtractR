import json
import os

transcript_path = r"C:\Users\AKILAN\.gemini\antigravity-ide\brain\765505db-d7c6-4325-9ba0-0408b18d74de\.system_generated\logs\transcript_full.jsonl"
output_path = r"C:\Users\AKILAN\.gemini\antigravity-ide\brain\765505db-d7c6-4325-9ba0-0408b18d74de\scratch_user_prompt.txt"

os.makedirs(os.path.dirname(output_path), exist_ok=True)

with open(transcript_path, 'r', encoding='utf-8') as f:
    first_line = f.readline()
    data = json.loads(first_line)
    content = data.get("content", "")
    
with open(output_path, 'w', encoding='utf-8') as f:
    f.write(content)

print(f"Successfully extracted {len(content)} characters to {output_path}")
