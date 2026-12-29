// No libraries, WebGL, inline CSS, network calls, or dynamic HTML. A real
// 3D coordinate model is projected onto Canvas for low-power devices.
const $ = id => document.getElementById(id);
const el = (tag, cls, text) => {
  const element = document.createElement(tag);
  if (cls) element.className = cls;
  if (text !== undefined) element.textContent = String(text);
  return element;
};
const COLORS = {healthy: "#52dfb2", degraded: "#ffbf69", failed: "#ff728b",
  pending: "#ffbf69", unknown: "#879eb9"};
const KINDS = {service: "Service", deployment: "Deployment", rs: "ReplicaSet", pod: "Pod", node: "Node placement"};
const caption = value => value == null ? "—" : String(value).replaceAll("_", " ").replace(/^./, c => c.toUpperCase());
const time = val => Number.isFinite(val) ? new Date(val * 1000).toLocaleString() : "—";
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const metric = (v, unit, scale = 1) => Number.isFinite(v) ? (v / scale).toLocaleString(undefined, {maximumFractionDigits: 2}) + unit : "Unavailable";
const field = (parent, label, value) => {
  const item = el("div", "topo-field"); item.append(el("span", "", label), el("strong", "", value ?? "—")); parent.append(item);
};
const FACES = [[0,1,2,3],[4,5,6,7],[0,1,5,4],[3,2,6,7],[0,3,7,4],[1,2,6,5]];
const CORNERS = [[-1,-1,-1],[1,-1,-1],[1,1,-1],[-1,1,-1],[-1,-1,1],[1,-1,1],[1,1,1],[-1,1,1]];
const empty = {count:0,incidents:[]};

function layout(snapshot) {
  const nodes = [], edges = [];
  const push = (kind, obj, x,y,z, size) => {
    const id = kind + ":" + (obj.uid ?? obj.name);
    nodes.push({id,kind,item:obj,x,y,z,size});
    return id;
  };
  const s = push("service",snapshot.service_resource,-350,-94,0,31);
  const d = push("deployment",snapshot.deployment,-350,94,0,32);
  const layers = (items, x, kind, spacing, size) => {
    const cols = Math.ceil(Math.sqrt(items.length / 1.5)) || 1, rows = Math.ceil(items.length / cols);
    return items.map((item,i) => push(kind,item,x,
      (Math.floor(i/cols)-(rows-1)/2)*spacing, (i%cols-(cols-1)/2)*spacing*.92, size));
  };
  const rs = layers(snapshot.replica_sets,-120,"rs",115,25);
  const pods = layers(snapshot.pods,110,"pod",100,24);
  const placements = [...new Set(snapshot.pods.map(p => p.node).filter(Boolean))].sort();
  const workerNodes = layers(placements.map(name => ({name,health:"unknown"})),340,"node",110,27);
  const link = (source,target,kind) => edges.push({source,target,kind});
  for (const id of rs) link(d,id,"ownership");
  snapshot.pods.forEach((p,i) => {
    link(s,pods[i],"selector");
    link("rs:"+p.replicaset_uid,pods[i],"ownership");
    if (p.node) link(pods[i],workerNodes[placements.indexOf(p.node)],"placement");
  });
  return {nodes,edges};
}

export class TopologyView {
  constructor(openIncident) {
    this.openIncident = openIncident;
    this.canvas = $("topology-canvas");
    this.ctx = this.canvas.getContext("2d");
    this.clear();
    $("topo-picker").addEventListener("change", e => this.choose(e.target.value));
    $("topo-left").addEventListener("click", () => this.orbit(-.23,0));
    $("topo-right").addEventListener("click", () => this.orbit(.23,0));
    $("topo-tilt").addEventListener("click", () => this.orbit(0,.2));
    $("topo-minus").addEventListener("click", () => this.changeZoom(.85));
    $("topo-plus").addEventListener("click", () => this.changeZoom(1.18));
    $("topo-reset").addEventListener("click", () => {this.resetCamera();this.draw();});
    this.canvas.addEventListener("pointerdown", e => {
      if (e.button !== 0 && e.pointerType === "mouse") return;
      this.drag = {id:e.pointerId,x:e.clientX,y:e.clientY,moved:false};
      this.canvas.setPointerCapture(e.pointerId);
    });
    this.canvas.addEventListener("pointermove", e => {
      if (this.drag?.id !== e.pointerId) return;
      const dx=e.clientX-this.drag.x, dy=e.clientY-this.drag.y;
      if (Math.abs(dx)+Math.abs(dy)>1) {
        this.drag.moved = true; this.orbit(dx*.008,dy*.008);
        this.drag.x=e.clientX;this.drag.y=e.clientY;
      }
    });
    this.canvas.addEventListener("pointerup",e => {
      if (this.drag?.id !== e.pointerId) return;
      if (!this.drag.moved) {
        const rect=this.canvas.getBoundingClientRect(), x=e.clientX-rect.left,y=e.clientY-rect.top;
        const hit=[...this.hits].reverse().find(n=>Math.abs(n.x-x)<=n.radius&&Math.abs(n.y-y)<=n.radius);
        if (hit) this.choose(hit.id);
      }
      this.drag=null;
    });
    this.canvas.addEventListener("pointercancel",()=>{this.drag=null;});
    if (typeof ResizeObserver !== "undefined") new ResizeObserver(() => this.draw()).observe(this.canvas);
  }
  resetCamera() { this.yaw=-.24;this.pitch=.29;this.zoom=1; }
  clear() {
    this.data=null;this.graph={nodes:[],edges:[]};this.selected=null;this.hits=[];this.drag=null;
    this.resetCamera();
    for (const id of ["topo-picker","topo-inspection","topo-unmatched"]) $(id).replaceChildren();
    for (const id of ["topo-pods","topo-ready","topo-incidents","topo-prometheus"]) $(id).textContent="—";
    $("topology-scope").textContent="";
    $("topology-workspace").hidden=true;$("topo-unmatched-section").hidden=true;
    $("topology-status").textContent="Waiting for collector";$("topology-status").className="badge blue";
    $("topology-notice").textContent="Collecting workload information…";$("topology-notice").hidden=false;
    if(this.ctx)this.ctx.clearRect(0,0,this.canvas.width,this.canvas.height);
  }
  disconnected() {
    this.clear();
    $("topology-status").textContent="API unavailable";$("topology-status").className="badge red";
    $("topology-notice").textContent="Unable to refresh topology. Cached resource health is hidden until the API reconnects.";
  }
  orbit(yaw,pitch) {
    this.yaw=(this.yaw+yaw)%(Math.PI*2);this.pitch=clamp(this.pitch+pitch,-.85,.85);this.draw();
  }
  changeZoom(factor) {this.zoom=clamp(this.zoom*factor,.65,2.4);this.draw();}
  overlay(node) {
    const key=node.kind==="service"?"service":node.kind==="pod"?node.id:null;
    return (key && this.data?.incident_overlay?.[key]) || empty;
  }
  render(data) {
    this.data=data;
    const live=data.status==="live", snapshot=data.snapshot;
    const label={live:"Live snapshot",stale:"Stale snapshot",unavailable:"Collector unavailable",not_configured:"Collector not configured"}[data.status]||"Unknown";
    $("topology-status").textContent=label;
    $("topology-status").className="badge "+(live?"green":data.status==="stale"?"amber":"blue");
    const notice=$("topology-notice");
    notice.hidden=false;notice.className="notice "+(live?"info":"");
    notice.textContent=live
      ? "Observed "+time(snapshot.observed_at)+" · Browser refreshes every 10 seconds. Health is observational, not a remediation authorization."
      : data.status==="stale" ? "Last known snapshot from "+time(snapshot.observed_at)+". The collector is delayed or failed; current resource health and metrics are unknown."
      : "No verified topology snapshot is available for your workload. Start the trusted read-only topology collector; no sample resources are fabricated.";
    const total=Object.values(data.incident_overlay).reduce((sum,o)=>sum+o.count,0);
    $("topo-incidents").textContent=String(total);
    const unmatched=data.incident_overlay.unmatched||empty;
    $("topo-unmatched-section").hidden=!unmatched.count;
    $("topo-unmatched").replaceChildren();
    if(unmatched.count)this.incidents($("topo-unmatched"),unmatched);
    if(!snapshot) {
      this.graph={nodes:[],edges:[]};this.hits=[];this.selected=null;
      $("topology-workspace").hidden=true;
      $("topo-picker").replaceChildren();$("topo-inspection").replaceChildren();
      for(const id of ["topo-pods","topo-ready","topo-prometheus"])$(id).textContent="—";
      return;
    }
    $("topology-workspace").hidden=false;
    $("topology-scope").textContent=snapshot.cluster+" / "+snapshot.namespace+" / "+snapshot.service;
    $("topo-pods").textContent=String(snapshot.pods.length)+(live?"":" (last)");
    $("topo-ready").textContent=live?String(snapshot.pods.filter(p=>p.health==="healthy").length):"Unknown";
    $("topo-prometheus").textContent=live?caption(snapshot.prometheus_status):"Stale";
    this.graph=layout(snapshot);
    if(!this.graph.nodes.some(n=>n.id===this.selected))this.selected=this.graph.nodes[0]?.id;
    const picker=$("topo-picker");picker.replaceChildren();
    for(const resource of this.graph.nodes) {
      const option=el("option","",KINDS[resource.kind]+" · "+resource.item.name+(this.overlay(resource).count?" • incident":""));
      option.value=resource.id;picker.append(option);
    }
    this.choose(this.selected);
  }
  incidents(parent, overlay) {
    parent.append(el("p","muted",overlay.count+" active incident"+(overlay.count===1?"":"s")+(overlay.count>5?" · showing latest 5":"")));
    const links=el("div","topo-incident-links");
    for(const item of overlay.incidents) {
      const button=el("button","button secondary small",item.incident_id+" · "+item.failure_type+" · "+caption(item.state));
      button.type="button";button.addEventListener("click",()=>this.openIncident(item.incident_id));links.append(button);
    }
    parent.append(links);
  }
  choose(id) {
    const n=this.graph.nodes.find(n=>n.id===id);
    if(!n)return;
    this.selected=id;$("topo-picker").value=id;
    const panel=$("topo-inspection");panel.replaceChildren();
    const live=this.data.status==="live", item=n.item;
    panel.append(el("p","muted",KINDS[n.kind]),el("h3","topo-resource-name",item.name));
    const health=live?item.health:"unknown";
    const tone={healthy:"green",failed:"red",degraded:"amber",pending:"amber",unknown:"blue"}[health]||"blue";
    panel.append(el("span","badge "+tone,n.kind==="node"?"Placement only":caption(health)));
    const fields=el("div","topo-fields");
    if(item.uid)field(fields,"UID",item.uid);
    if(n.kind==="service")field(fields,"Scope","app="+this.data.service);
    if(n.kind==="deployment"||n.kind==="rs"){
      field(fields,"Desired replicas",live?item.desired:"Unknown");
      field(fields,"Ready replicas",live?item.ready:"Unknown");
    }
    if(n.kind==="pod") {
      field(fields,"Phase",live?item.phase:"Unknown");field(fields,"Ready containers",live?item.ready+"/"+item.containers:"Unknown");
      field(fields,"Restarts",live?item.restarts:"Unknown");field(fields,"Scheduled node",item.node||"Not scheduled");
      field(fields,"Created",time(item.created_at));
    }
    if(n.kind==="node") {
      field(fields,"Scoped pods",this.data.snapshot.pods.filter(p=>p.node===item.name).length);
      field(fields,"Node health","Not queried");
    }
    panel.append(fields);
    if(n.kind==="pod"){
      panel.append(el("h3","","Prometheus telemetry"));
      const values=el("div","topo-fields"), m=live?item.metrics:{};
      field(values,"Scrape",m.scrape_up===1?"Up":m.scrape_up===0?"Down":"Unavailable");
      field(values,"HTTP requests",metric(m.http_rps," req/s"));
      field(values,"HTTP 5xx",metric(m.http_5xx_rps," req/s"));
      field(values,"CPU usage",metric(m.cpu_cores," cores"));
      field(values,"Memory",metric(m.memory_bytes," MiB",1048576));
      panel.append(values,el("p","muted","Missing or stale series are unavailable, not zero."));
    }
    if(n.kind==="service"||n.kind==="pod"){
      panel.append(el("h3","","Incident overlay"));this.incidents(panel,this.overlay(n));
    }
    this.draw();
  }
  draw() {
    if(!this.ctx||!this.graph.nodes.length||$("topology-workspace").hidden)return;
    const rect=this.canvas.getBoundingClientRect(), width=rect.width,height=rect.height;
    if(width<1||height<1)return;
    const ratio=Math.min(window.devicePixelRatio||1,2), pixelW=Math.round(width*ratio),pixelH=Math.round(height*ratio), ctx=this.ctx;
    if(this.canvas.width!==pixelW||this.canvas.height!==pixelH){this.canvas.width=pixelW;this.canvas.height=pixelH;}
    ctx.setTransform(ratio,0,0,ratio,0,0);
    ctx.clearRect(0,0,width,height);
    const background=ctx.createRadialGradient(width*.5,height*.4,8,width*.5,height*.4,Math.max(width,height)*.78);
    background.addColorStop(0,"#142d43");background.addColorStop(.58,"#0b1b2b");background.addColorStop(1,"#07111e");
    ctx.fillStyle=background;ctx.fillRect(0,0,width,height);
    const cy=Math.cos(this.yaw),sy=Math.sin(this.yaw),cp=Math.cos(this.pitch),sp=Math.sin(this.pitch);
    const transform=(x,y,z)=>{
      const px=x*cy+z*sy,pz=-x*sy+z*cy;
      return {x:px,y:y*cp-pz*sp,z:y*sp+pz*cp};
    };
    const transformed=this.graph.nodes.map(n=>transform(n.x,n.y,n.z));
    const xs=transformed.map(n=>n.x),ys=transformed.map(n=>n.y);
    const minX=Math.min(...xs)-60,maxX=Math.max(...xs)+60,minY=Math.min(...ys)-65,maxY=Math.max(...ys)+65;
    const scale=Math.min((width-24)/(maxX-minX),(height-90)/(maxY-minY))*this.zoom;
    const centerX=(minX+maxX)/2,centerY=(minY+maxY)/2;
    const project=(x,y,z)=>{
      const p=transform(x,y,z);
      return {x:width/2+(p.x-centerX)*scale,y:height/2+(p.y-centerY)*scale,z:p.z};
    };
    // Subtle perspective grid, drawn separately from the resource geometry.
    ctx.strokeStyle="#2b526b45";ctx.lineWidth=1;
    const floor=Math.max(145,...this.graph.nodes.map(n=>n.y+55));
    for(let i=-500;i<=500;i+=75){
      const a=project(-510,floor,i),b=project(510,floor,i),c=project(i,floor,-510),d=project(i,floor,510);
      ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.moveTo(c.x,c.y);ctx.lineTo(d.x,d.y);ctx.stroke();
    }
    const positions=new Map(this.graph.nodes.map(n=>[n.id,project(n.x,n.y,n.z)]));
    for(const edge of this.graph.edges){
      const a=positions.get(edge.source),b=positions.get(edge.target);if(!a||!b)continue;
      ctx.strokeStyle=edge.kind==="ownership"?"#6cc9e58f":edge.kind==="selector"?"#74b4db50":"#9d9ee371";
      ctx.lineWidth=edge.kind==="ownership"?1.5:1;ctx.setLineDash(edge.kind==="ownership"?[]:[4,5]);
      ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();
    }
    ctx.setLineDash([]);
    const order=[...this.graph.nodes].sort((a,b)=>positions.get(a.id).z-positions.get(b.id).z);
    this.hits=[];
    for(const n of order){
      const p=positions.get(n.id),selected=n.id===this.selected,active=this.data.status==="live" && this.overlay(n).count>0;
      const color=COLORS[this.data.status==="live"?n.item.health:"unknown"]||COLORS.unknown;
      const pts=CORNERS.map(([x,y,z])=>project(n.x+x*n.size,n.y+y*n.size,n.z+z*n.size));
      const radius=Math.max(11,Math.max(...pts.map(q=>Math.max(Math.abs(q.x-p.x),Math.abs(q.y-p.y)))));
      if(active||selected){
        ctx.strokeStyle=active?"#f275cf":"#97e7ff";ctx.lineWidth=selected?2:1.4;
        ctx.shadowBlur=active?13:6;ctx.shadowColor=ctx.strokeStyle;
        ctx.beginPath();ctx.ellipse(p.x,p.y,radius+5,radius+4,0,0,Math.PI*2);ctx.stroke();ctx.shadowBlur=0;
      }
      const faces=FACES.map((indices,index)=>({index,indices,z:indices.reduce((a,i)=>a+pts[i].z,0)/4})).sort((a,b)=>a.z-b.z);
      for(const face of faces.slice(3)){
        const v=face.indices.map(i=>pts[i]);ctx.beginPath();ctx.moveTo(v[0].x,v[0].y);v.slice(1).forEach(q=>ctx.lineTo(q.x,q.y));ctx.closePath();
        ctx.fillStyle="#12283d";ctx.fill();
        ctx.fillStyle=color+["38","55","28","46","25","50"][face.index];ctx.fill();
        ctx.strokeStyle=color;ctx.lineWidth=selected?1.7:.9;ctx.stroke();
      }
      this.hits.push({id:n.id,x:p.x,y:p.y,radius});
      if(active){
        ctx.fillStyle="#f275cf";ctx.beginPath();ctx.arc(p.x+radius*.72,p.y-radius*.73,4.5,0,Math.PI*2);ctx.fill();
      }
      // Keep dense maps readable. Every resource remains selectable in picker.
      if(this.graph.nodes.length<=22||selected||active){
        const max=width<480?12:19, name=n.item.name.length>max?n.item.name.slice(0,max-1)+"…":n.item.name;
        ctx.textAlign="center";ctx.font=(selected?"650 ":"500 ")+"10px system-ui,sans-serif";
        ctx.fillStyle=selected?"#effbff":"#bdd0e4";ctx.fillText(name,p.x,p.y+radius+12);
        ctx.font="9px system-ui,sans-serif";ctx.fillStyle=active?"#f275cf":"#7f9bb5";
        const overlay=this.overlay(n);
        const label=active ? overlay.incidents[0].failure_type+(overlay.count>1?" +"+(overlay.count-1):"") : KINDS[n.kind];
        ctx.fillText(label,p.x,p.y+radius+24);
      }
    }
  }
}
