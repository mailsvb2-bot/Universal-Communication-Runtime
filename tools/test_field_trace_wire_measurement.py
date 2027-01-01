import unittest
from copy import deepcopy
from tools.field_trace.analyze import analyze, LIMIT


def trace_and_manifest():
    sites={key:{"file":"test"} for key in ("nativeFrameSealed","videoWireObservation")}
    manifest={"sourceSha":"a"*40,"files":{},"sites":sites}
    trace={"schema":"ucr-test-browser-sidecar-v3","clock":"monotonic-ms","sourceSha":"a"*40,"originalSources":{},"sites":sites,
           "limit":LIMIT,"full":False,"active":False,"rejected":0,"rejectionCounts":[],"hookErrors":0,"nativeBundleSha256":None,"rows":[]}
    def add(event,values):
        rows=trace["rows"]; rows.append({"sequence":len(rows)+1,"elapsedMs":len(rows),"event":event,"site":None if event=="trace-start" else event,"values":values})
    add("trace-start",{})
    def sample(p,h,f,same,route=False,unique=True,state=None):
        now=len(trace["rows"])*1000
        census={"videoRtpReports":1,"videoActiveReports":1,"videoInactiveReports":0,"videoUnknownActiveReports":0,
                "videoCameraReports":int(unique),"videoOtherReports":0,"videoUnboundReports":int(not unique),
                "videoConflictingReports":0,"videoAuxiliaryReports":0,"videoIncompleteReports":0,
                "videoMissingCodecReports":0,"videoTransportUnboundReports":0,"videoSourceUnprovedReports":0}
        add("videoWireObservation",{"uniqueVideoSender":unique,"sameVideoOwner":same,"pairChanged":route,
            "sentVideoPackets":p,"sentVideoHeaderBytes":h,"encodedVideoFrames":f,"retransmittedVideoPackets":None,
            "videoSampleMs":now,"previousVideoSampleMs":now-1000,
            "videoWireState":state or ("progress" if same else "baseline"),**census})
    add("nativeFrameSealed",{"route":"video","frameType":"delta","e2eeOverheadBytes":104})
    add("nativeFrameSealed",{"route":"video","frameType":"key","e2eeOverheadBytes":200})
    add("nativeFrameSealed",{"route":"audio","frameType":"unknown","e2eeOverheadBytes":10})
    add("nativeFrameSealed",{"route":"video","frameType":"delta","e2eeOverheadBytes":None})
    sample(10,300,4,False)
    sample(14,420,6,True)
    sample(15,450,7,False,True,state="route-change")  # route fence, no cross-route interval
    sample(1,30,1,False,state="encoding-set-change")  # new owner
    sample(2,60,2,True)
    sample(None,None,None,False,unique=False,state="unbound-encoding")
    sample(40,1200,12,False) # cannot bridge unknown owner
    sample(38,1140,11,False,state="counter-reset") # reset cannot be a measurement
    return trace,manifest


class WireMeasurementTests(unittest.TestCase):
    def test_numeric_transform_overhead_and_owner_fenced_rtp_header_windows(self):
        trace,manifest=trace_and_manifest(); result=analyze(trace,manifest)
        self.assertEqual(result["observedTransformOverhead"]["video"],{"frames":2,"totalOverheadBytes":304,"maxOverheadBytes":200})
        self.assertEqual(result["observedTransformOverhead"]["audio"]["frames"],1)
        self.assertEqual(result["uniqueOutboundVideoHeaderWindows"],{"comparableWindows":2,"headerBytes":150,"encodedFrames":3,"rtpPackets":5})
        self.assertFalse(result["qoeProven"])
        trace["rows"][6]["values"]["previousVideoSampleMs"]=0
        with self.assertRaises(ValueError):
            analyze(trace,manifest)

    def test_bad_counter_or_scope_rejected_not_silently_reported(self):
        trace,manifest=trace_and_manifest()
        for row,key,value in ((1,"e2eeOverheadBytes",-1),(1,"e2eeOverheadBytes",True),(5,"sentVideoHeaderBytes",-1),
                              (5,"sentVideoPackets",True),(7,"sameVideoOwner",True),(10,"sentVideoPackets",1),
                              (1,"sentVideoHeaderBytes",5),(6,"videoWireState","static-fresh"),(6,"videoCameraReports",0),
                              (6,"sentVideoHeaderBytes",310),(6,"videoActiveReports",2),(6,"videoSourceUnprovedReports",1),
                              (6,"retransmittedVideoPackets",200),(6,"videoWireState","arbitrary string")):
            bad=deepcopy(trace);bad["rows"][row]["values"][key]=value
            with self.assertRaises(ValueError):
                analyze(bad,manifest)
