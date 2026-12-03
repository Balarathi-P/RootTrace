from __future__ import annotations

from datetime import datetime, timezone
import json

from fastapi.testclient import TestClient

from roottrace.api.app import create_app
from roottrace.persistence.models import ApplicationRow, ConfiguredServiceRow, InvestigationRow, TopologySnapshotRow
from roottrace.providers._jaeger import JaegerTraceAdapter

APP_ID="22222222-2222-4222-8222-222222222222"
START="2026-11-18T10:00:00Z"
END="2026-11-18T10:10:00Z"

def client(tmp_path):
    app=create_app(database_path=tmp_path/"apps.db",start_worker=False)
    return app,TestClient(app)

def test_application_creation_and_service_scope_preserves_legacy_rows(tmp_path):
    app,c=client(tmp_path)
    with c:
        a=c.post('/api/v1/applications',json={"name":"App A","environment":"test","service_namespace":"ns-a","provider_config_ref":"default"})
        assert a.status_code==200
        aid=a.json()['application_id']
        assert 'jaeger_url' not in a.text and 'password' not in a.text
        assert c.get('/api/v1/applications/not-a-uuid').status_code==404
        assert c.post(f'/api/v1/applications/{aid}/services',json={"service_name":"checkout","service_namespace":"ns-a"}).status_code==200
        assert c.post(f'/api/v1/applications/{aid}/services',json={"service_name":"checkout","service_namespace":"ns-a"}).status_code==409
        inv=c.post('/api/v1/investigations',json={"application_id":aid,"service":"checkout","incident_start":START,"incident_end":END,"provider_mode":"fixture"})
        assert inv.status_code==202
        row=c.app.state.session_factory().get(InvestigationRow,inv.json()['investigation_id'])
        assert row.application_id==aid and row.service_namespace=="ns-a"
        assert c.post('/api/v1/investigations',json={"application_id":aid,"service":"payment","incident_start":START,"incident_end":END,"provider_mode":"fixture"}).status_code==422
        assert c.get('/api/v1/applications').json()['items'][0]['provider_config_ref']=='default'

def test_discovery_persists_interval_and_trace_span_provenance(tmp_path,monkeypatch):
    monkeypatch.setenv("ROOTTRACE_JAEGER_URL", "http://jaeger.test")
    app,c=client(tmp_path)
    calls=[]
    ns=int(datetime(2026,11,18,10,0,tzinfo=timezone.utc).timestamp()*1_000_000_000)
    result={"result":{"resourceSpans":[
      {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}},{"key":"service.namespace","value":{"stringValue":"demo"}},{"key":"service.version","value":{"stringValue":"1.2"}}]},"scopeSpans":[{"spans":[{"traceId":"trace-1","spanId":"span-a","parentSpanId":"","startTimeUnixNano":str(ns),"endTimeUnixNano":str(ns+1000),"name":"POST /checkout","attributes":[]}]}]},
      {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"payment"}},{"key":"service.namespace","value":{"stringValue":"demo"}}]},"scopeSpans":[{"spans":[{"traceId":"trace-1","spanId":"span-b","parentSpanId":"span-a","startTimeUnixNano":str(ns+2000),"endTimeUnixNano":str(ns+3000),"name":"charge","attributes":[]}]}]}
    ]}}
    def get(self,path,params):
        calls.append((path,params))
        if path.endswith('/services'): return 200,json.dumps({"services":["checkout","payment"]})
        return 200,json.dumps(result)
    monkeypatch.setattr(JaegerTraceAdapter,'_get',get)
    with c:
        a=c.post('/api/v1/applications',json={"name":"Demo","service_namespace":"demo","provider_config_ref":"default"}).json()
        snap=c.post(f"/api/v1/applications/{a['application_id']}/discover",json={"start":START,"end":END})
        assert snap.status_code==200, snap.text
        s=snap.json()
        assert s['query_interval']=={"start":START,"end":END}
        assert {x['service_name'] for x in s['services']}=={'checkout','payment'}
        assert len(s['dependencies'])==1
        observation=s['dependencies'][0]['observations'][0]
        assert observation['trace_id']=='trace-1' and observation['parent_span_id']=='span-a' and observation['span_id']=='span-b'
        assert c.get(f"/api/v1/applications/{a['application_id']}/topology").json()['snapshot_id']==s['snapshot_id']
        snap2=c.post(f"/api/v1/applications/{a['application_id']}/discover",json={"start":START,"end":END}).json()
        assert snap2['snapshot_id']!=s['snapshot_id']
        assert len(c.get(f"/api/v1/applications/{a['application_id']}/topology/snapshots").json()['items'])==2
        assert all(params.get('query.startTimeMin')==START and params.get('query.startTimeMax')==END for path,params in calls if path.endswith('/traces'))

def test_missing_provider_profile_rejected_and_unavailable_provider_recorded(tmp_path,monkeypatch):
    app,c=client(tmp_path)
    with c:
        invalid=c.post('/api/v1/applications',json={"name":"No provider","provider_config_ref":"unset_profile"})
        assert invalid.status_code==422
        monkeypatch.setenv('ROOTTRACE_PROVIDER_UNSET_PROFILE_JAEGER_URL','http://jaeger.test')
        monkeypatch.setattr(JaegerTraceAdapter,'_get',lambda _self,_path,_params:(0,''))
        a=c.post('/api/v1/applications',json={"name":"No provider","provider_config_ref":"unset_profile"})
        assert a.status_code==200
        r=c.post(f"/api/v1/applications/{a.json()['application_id']}/discover",json={"start":START,"end":END})
        assert r.status_code==200 and r.json()['completeness']=='partial'
        assert r.json()['errors'][0]['http_status']==0

def test_same_service_name_isolated_by_application_and_namespace(tmp_path):
    app,c=client(tmp_path)
    with c:
        ids=[]
        for name,ns in [('App A','ns-a'),('App B','ns-b')]:
            row=c.post('/api/v1/applications',json={"name":name,"service_namespace":ns,"provider_config_ref":"default"}).json()
            ids.append(row['application_id'])
            assert c.post(f"/api/v1/applications/{row['application_id']}/services",json={"service_name":"checkout","service_namespace":ns}).status_code==200
            create={"application_id":row['application_id'],"service":"checkout","service_namespace":ns,"incident_start":START,"incident_end":END,"provider_mode":"fixture"}
            assert c.post('/api/v1/investigations',json=create).status_code==202
        assert ids[0]!=ids[1]
        assert c.post('/api/v1/investigations',json={"application_id":ids[0],"service":"checkout","service_namespace":"ns-b","incident_start":START,"incident_end":END,"provider_mode":"fixture"}).status_code==422
        assert len(c.get('/api/v1/investigations',params={'application_id':ids[0]}).json()['items'])==1
        assert len(c.get('/api/v1/investigations',params={'application_id':ids[1]}).json()['items'])==1

def test_inactive_application_rejects_new_investigation(tmp_path):
    app,c=client(tmp_path)
    with c:
        row=c.post('/api/v1/applications',json={"name":"Inactive","provider_config_ref":"default"}).json()
        aid=row['application_id']
        assert c.patch(f'/api/v1/applications/{aid}/active?active=false').status_code==200
        assert c.post(f'/api/v1/applications/{aid}/services',json={"service_name":"checkout"}).status_code==200
        create={"application_id":aid,"service":"checkout","incident_start":START,"incident_end":END,"provider_mode":"fixture"}
        assert c.post('/api/v1/investigations',json=create).status_code==422
        assert c.patch(f'/api/v1/applications/{aid}/active?active=true').json()['active'] is True

def test_namespace_policy_rejects_cross_namespace_query():
    from roottrace.models import IncidentContext, InvestigationLimits, ToolName
    from roottrace.policy import PolicyViolation, ToolPolicy
    incident=IncidentContext(incident_id='i-1',title='scoped',affected_service='checkout',allowed_services=('checkout',),
        application_id=APP_ID,service_namespace='ns-a',window_start=datetime(2026,11,18,10,0,tzinfo=timezone.utc),window_end=datetime(2026,11,18,10,10,tzinfo=timezone.utc))
    policy=ToolPolicy(incident,InvestigationLimits())
    args={"service":"checkout","service_namespace":"ns-b","start":START,"end":END}
    try:
        policy.validate(ToolName.QUERY_TRACES,args,{})
    except PolicyViolation as exc:
        assert 'namespace' in str(exc)
    else:
        raise AssertionError('cross-namespace query was allowed')

def test_same_display_name_and_missing_service_metadata_are_not_merged(tmp_path,monkeypatch):
    import json
    monkeypatch.setenv('ROOTTRACE_JAEGER_URL','http://jaeger.test')
    app,c=client(tmp_path)
    now=int(datetime(2026,11,18,10,0,tzinfo=timezone.utc).timestamp()*1_000_000_000)
    def resource(namespace,trace,span):
        attrs=[{"key":"service.name","value":{"stringValue":"checkout"}}]
        if namespace is not None: attrs.append({"key":"service.namespace","value":{"stringValue":namespace}})
        return {"resource":{"attributes":attrs},"scopeSpans":[{"spans":[{"traceId":trace,"spanId":span,"parentSpanId":"","startTimeUnixNano":str(now),"endTimeUnixNano":str(now+1000),"name":"request","attributes":[]}]}]}
    response={"result":{"resourceSpans":[resource('payments','trace-a','span-a'),resource(None,'trace-b','span-b')]}}
    monkeypatch.setattr(JaegerTraceAdapter,'_get',lambda _self,path,_params:(200,json.dumps({"services":["checkout"]}) if path.endswith('/services') else json.dumps(response)))
    with c:
        a=c.post('/api/v1/applications',json={"name":"Identity","provider_config_ref":"default"}).json()
        snapshot=c.post(f"/api/v1/applications/{a['application_id']}/discover",json={"start":START,"end":END}).json()
        assert len(snapshot['services'])==2
        assert {x['service_namespace'] for x in snapshot['services']}=={'payments',None}
        assert all(x['service_version'] is None for x in snapshot['services'])


