from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
import os
import sys
import uuid
import time
import json
from typing import List, Dict, Optional
from pydantic import BaseModel

# Add parent directory to path to import forensics_engine
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from forensics_engine import MemoryScanner, ChatExtractor, KeyFinder, YaraScanner, FileCarver, IOCExtractor

app = FastAPI(title="Advanced Forensics API")

# Enable CORS for the frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage for analysis tasks
tasks = {}

class AnalysisResult(BaseModel):
    task_id: str
    status: str
    progress: int
    findings: Optional[Dict] = None

@app.get("/processes")
def get_processes():
    scanner = MemoryScanner()
    return scanner.get_processes()

def run_analysis_task(task_id: str, pid: int):
    try:
        tasks[task_id]["status"] = "Capturing Memory"
        tasks[task_id]["progress"] = 20
        
        scanner = MemoryScanner()
        memory_data = scanner.read_process_memory(pid)
        
        if not memory_data:
            tasks[task_id]["status"] = "Failed: Could not capture memory"
            return
            
        tasks[task_id]["status"] = "Extracting Chats"
        tasks[task_id]["progress"] = 50
        
        extractor = ChatExtractor()
        chat_results = extractor.extract(memory_data)
        
        tasks[task_id]["status"] = "Finding Keys"
        tasks[task_id]["progress"] = 80
        
        key_finder = KeyFinder()
        key_results = key_finder.find_keys(memory_data)
        
        tasks[task_id]["status"] = "Running YARA Rules"
        tasks[task_id]["progress"] = 90
        
        yara_scanner = YaraScanner()
        yara_results = yara_scanner.scan(memory_data)

        tasks[task_id]["status"] = "Carving Artifacts"
        tasks[task_id]["progress"] = 95

        carver = FileCarver()
        carve_results = carver.carve(memory_data)
        
        ioc_extractor = IOCExtractor()
        ioc_results = ioc_extractor.extract(memory_data)
        
        tasks[task_id]["status"] = "Complete"
        tasks[task_id]["progress"] = 100
        tasks[task_id]["findings"] = {
            "chats": chat_results,
            "keys": key_results,
            "yara": yara_results,
            "carved_files": carve_results,
            "iocs": ioc_results,
            "metadata": {
                "process_id": pid,
                "capture_time": str(time.time()),
                "total_bytes": len(memory_data)
            }
        }
        
        # Save to disk
        os.makedirs("reports", exist_ok=True)
        report_path = f"reports/report_{task_id}.json"
        with open(report_path, "w", encoding='utf-8') as f:
            json.dump(tasks[task_id]["findings"], f)
        tasks[task_id]["findings"]["report_file"] = report_path

    except Exception as e:
        tasks[task_id]["status"] = f"Error: {str(e)}"

@app.post("/analyze/{pid}")
def start_analysis(pid: int, background_tasks: BackgroundTasks):
    task_id = str(uuid.uuid4())
    tasks[task_id] = {
        "task_id": task_id,
        "status": "Initializing",
        "progress": 0,
        "findings": None
    }
    background_tasks.add_task(run_analysis_task, task_id, pid)
    return {"task_id": task_id}

@app.get("/status/{task_id}")
def get_status(task_id: str):
    if task_id not in tasks:
        raise HTTPException(status_code=404, detail="Task not found")
    return tasks[task_id]

@app.get("/results/{task_id}")
def get_results(task_id: str):
    if task_id not in tasks or tasks[task_id]["status"] != "Complete":
        raise HTTPException(status_code=400, detail="Analysis not complete or not found")
    return tasks[task_id]["findings"]

@app.get("/reports")
def get_reports():
    if not os.path.exists("reports"):
        return []
    reports_list = []
    for f in os.listdir("reports"):
        if f.endswith(".json"):
            report_id = f.replace("report_", "").replace(".json", "")
            reports_list.append({
                "id": report_id,
                "created": os.path.getctime(os.path.join("reports", f))
            })
    return sorted(reports_list, key=lambda x: x["created"], reverse=True)

@app.get("/reports/{report_id}")
def load_report(report_id: str):
    file_path = f"reports/report_{report_id}.json"
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Report not found")
    with open(file_path, "r", encoding='utf-8') as f:
        return json.load(f)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8085)
