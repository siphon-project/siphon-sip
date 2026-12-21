"""SIPp scenario generators. Every scenario is written fresh into the case directory."""
from xml.sax.saxutils import escape


def _sdp(offer_lines, user):
    lines = [
        "v=0",
        f"o={user} 53655765 2353687637 IN IP[local_ip_type] [local_ip]",
        "s=-",
        "c=IN IP[media_ip_type] [media_ip]",
        "t=0 0",
    ] + offer_lines
    return "\n".join(lines) + "\n"


AUDIO_LINES = [
    "m=audio [media_port] RTP/AVP 0 8 101",
    "a=rtpmap:0 PCMU/8000",
    "a=rtpmap:8 PCMA/8000",
    "a=rtpmap:101 telephone-event/8000",
    "a=fmtp:101 0-15",
    "a=ptime:20",
]
NO_MEDIA_LINES = ["m=audio [media_port] RTP/AVP 0", "a=rtpmap:0 PCMU/8000"]


def _play(pcap, kind="audio"):
    if not pcap:
        return ""
    return f'<nop><action><exec play_pcap_{kind}="{escape(pcap)}"/></action></nop>\n'


def uac_xml(user="alice", media_pcap=None, with_media_sdp=False, infos=(), hold_ms=800, final=200,
            ruri_param="", cancel_after_ms=None, sdp_lines=None):
    """UAC: INVITE, optional INFOs, optional pcap play, hold, BYE.

    final != 200 -> expects that final response and ACKs it (no BYE).
    """
    lines = sdp_lines or (AUDIO_LINES if (media_pcap or with_media_sdp) else NO_MEDIA_LINES)
    sdp = _sdp(lines, user)
    out = ['<?xml version="1.0" encoding="UTF-8" ?>', '<scenario name="pcap-e2e uac">']
    out.append(f"""<send retrans="500"><![CDATA[
INVITE sip:bob@[remote_ip]:[remote_port]{ruri_param} SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:{user}@[local_ip]>;tag=[pid]SIPpTag00[call_number]
To: <sip:bob@[remote_ip]>
Call-ID: [call_id]
CSeq: 1 INVITE
Contact: <sip:{user}@[local_ip]:[local_port];transport=[transport]>
Max-Forwards: 70
Content-Type: application/sdp
Content-Length: [len]

{sdp}]]></send>
<recv response="100" optional="true"/>
<recv response="180" optional="true"/>
<recv response="183" optional="true"/>
""")
    if final != 200:
        out.append(f'<recv response="{final}" rtd="true" crlf="true"/>')
        out.append("""<send><![CDATA[
ACK sip:bob@[remote_ip]:[remote_port] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:%s@[local_ip]>;tag=[pid]SIPpTag00[call_number]
To: <sip:bob@[remote_ip]>[peer_tag_param]
Call-ID: [call_id]
CSeq: 1 ACK
Content-Length: 0

]]></send>""" % user)
        out.append("</scenario>")
        return "\n".join(out)
    out.append('<recv response="200" rtd="true" crlf="true" rrs="true"/>')
    out.append("""<send><![CDATA[
ACK [next_url] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:%s@[local_ip]>;tag=[pid]SIPpTag00[call_number]
To: <sip:bob@[remote_ip]>[peer_tag_param]
Call-ID: [call_id]
CSeq: 1 ACK
[routes]
Max-Forwards: 70
Content-Length: 0

]]></send>""" % user)
    out.append(_play(media_pcap))
    cseq = 2
    for delay_ms, body in infos:
        out.append(f'<pause milliseconds="{delay_ms}"/>')
        out.append(f"""<send retrans="500"><![CDATA[
INFO [next_url] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:{user}@[local_ip]>;tag=[pid]SIPpTag00[call_number]
To: <sip:bob@[remote_ip]>[peer_tag_param]
Call-ID: [call_id]
CSeq: {cseq} INFO
[routes]
Max-Forwards: 70
Content-Type: text/plain
Content-Length: {len(body)}

{body}]]></send>
<recv response="200" crlf="true"/>""")
        cseq += 1
    out.append(f'<pause milliseconds="{hold_ms}"/>')
    out.append(f"""<send retrans="500"><![CDATA[
BYE [next_url] SIP/2.0
Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]
From: <sip:{user}@[local_ip]>;tag=[pid]SIPpTag00[call_number]
To: <sip:bob@[remote_ip]>[peer_tag_param]
Call-ID: [call_id]
CSeq: {cseq} BYE
[routes]
Max-Forwards: 70
Content-Length: 0

]]></send>
<recv response="200" crlf="true"/>
<pause milliseconds="300"/>
</scenario>""")
    return "\n".join(out)


def uas_busy_xml(code=486, reason="Busy Here"):
    return f"""<?xml version="1.0" encoding="UTF-8" ?>
<scenario name="pcap-e2e uas busy">
<recv request="INVITE" crlf="true"/>
<send><![CDATA[
SIP/2.0 {code} {reason}
[last_Via:]
[last_From:]
[last_To:];tag=[pid]SIPpTag01[call_number]
[last_Call-ID:]
[last_CSeq:]
Content-Length: 0

]]></send>
<recv request="ACK" crlf="true"/>
<pause milliseconds="500"/>
</scenario>"""


def uas_xml(media_pcap=None, with_media_sdp=False, answer_delay_ms=300, final=200, sdp_lines=None):
    lines = sdp_lines or (AUDIO_LINES if (media_pcap or with_media_sdp) else NO_MEDIA_LINES)
    sdp = _sdp(lines, "bob")
    out = ['<?xml version="1.0" encoding="UTF-8" ?>', '<scenario name="pcap-e2e uas">']
    out.append('<recv request="INVITE" crlf="true"/>')
    out.append("""<send><![CDATA[
SIP/2.0 180 Ringing
[last_Via:]
[last_Record-Route:]
[last_From:]
[last_To:];tag=[pid]SIPpTag01[call_number]
[last_Call-ID:]
[last_CSeq:]
Contact: <sip:bob@[local_ip]:[local_port];transport=[transport]>
Content-Length: 0

]]></send>""")
    out.append(f'<pause milliseconds="{answer_delay_ms}"/>')
    out.append(f"""<send retrans="500"><![CDATA[
SIP/2.0 200 OK
[last_Via:]
[last_Record-Route:]
[last_From:]
[last_To:];tag=[pid]SIPpTag01[call_number]
[last_Call-ID:]
[last_CSeq:]
Contact: <sip:bob@[local_ip]:[local_port];transport=[transport]>
Content-Type: application/sdp
Content-Length: [len]

{sdp}]]></send>
<recv request="ACK" crlf="true"/>
{_play(media_pcap)}<recv request="BYE" crlf="true"/>
<send><![CDATA[
SIP/2.0 200 OK
[last_Via:]
[last_From:]
[last_To:]
[last_Call-ID:]
[last_CSeq:]
Content-Length: 0

]]></send>
<pause milliseconds="300"/>
</scenario>""")
    return "\n".join(out)


def uas_cancelled_xml():
    """UAS that rings and waits to be CANCELled (a fork's losing branch)."""
    return """<?xml version="1.0" encoding="UTF-8" ?>
<scenario name="pcap-e2e uas cancelled">
<recv request="INVITE" crlf="true"/>
<send><![CDATA[
SIP/2.0 180 Ringing
[last_Via:]
[last_From:]
[last_To:];tag=[pid]SIPpTag02[call_number]
[last_Call-ID:]
[last_CSeq:]
Contact: <sip:bob@[local_ip]:[local_port];transport=[transport]>
Content-Length: 0

]]></send>
<recv request="CANCEL" crlf="true"/>
<send><![CDATA[
SIP/2.0 200 OK
[last_Via:]
[last_From:]
[last_To:]
[last_Call-ID:]
[last_CSeq:]
Content-Length: 0

]]></send>
<send><![CDATA[
SIP/2.0 487 Request Terminated
[last_Via:]
[last_From:]
[last_To:];tag=[pid]SIPpTag02[call_number]
[last_Call-ID:]
CSeq: 1 INVITE
Content-Length: 0

]]></send>
<recv request="ACK" crlf="true"/>
<pause milliseconds="300"/>
</scenario>"""
