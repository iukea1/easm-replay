// Cloud match: what the cloud accounts say we own, compared with what the scans saw. No access to an account is
// needed: people run a command that only reads, and hand over what it printed.

import { post } from "./api.js";
import { X } from "./place.js";
import { ago, copy, dialog, form, h, plural, sheetHead, toast } from "./ui.js";

const LIMIT = 8 * 1024 * 1024 - 4096; // of the whole request
const COMMANDS = {
  AWS: ["All regions in one go, because a new export replaces the last one. The role SecurityAudit is enough.", `for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-network-interfaces --region "$r" --output json
  aws ec2 describe-addresses --region "$r" --output json
  aws elbv2 describe-load-balancers --region "$r" --output json
  aws rds describe-db-instances --region "$r" --output json
done > export.json`],
  "AWS: DNS": ["Once per zone.", "aws route53 list-resource-record-sets --hosted-zone-id ZONE --output json > export.json"],
  "AWS: CloudFront": ["", "aws cloudfront list-distributions --output json > export.json"],
  Azure: ["Up to 1,000 resources. The role Reader is enough.", `az graph query --first 1000 -q "resources | where type in~ ('microsoft.network/publicipaddresses','microsoft.web/sites','microsoft.cdn/profiles/afdendpoints','microsoft.cdn/profiles/endpoints','microsoft.network/trafficmanagerprofiles','microsoft.storage/storageaccounts','microsoft.app/containerapps','microsoft.sql/servers') | project id, type, location, subscriptionId, ip=properties.ipAddress, fqdn=properties.dnsSettings.fqdn, host=properties.defaultHostName, hosts=properties.hostNames, endpoint=properties.hostName, tm=properties.dnsConfig.fqdn, sql=properties.fullyQualifiedDomainName, app=properties.configuration.ingress.fqdn, blob=properties.primaryEndpoints.blob, web=properties.primaryEndpoints.web, pna=properties.publicNetworkAccess" -o json > export.json`],
  "Azure: DNS": ["Once per zone.", "az network dns record-set list -g GROUP -z ZONE -o json > export.json"],
  "Azure: address ranges": ["So that we know which addresses are Azure's.", "az network list-service-tags --location westeurope -o json > export.json"],
  "Google Cloud": ["The role roles/cloudasset.viewer is enough.", "gcloud asset list --organization=ORG_ID --content-type=resource --asset-types=compute.googleapis.com/Instance,compute.googleapis.com/Address,compute.googleapis.com/GlobalAddress,compute.googleapis.com/ForwardingRule,compute.googleapis.com/GlobalForwardingRule,run.googleapis.com/Service,sqladmin.googleapis.com/Instance,dns.googleapis.com/ResourceRecordSet --format=json > export.json"],
  Cloudflare: ["A token that may read DNS is enough.", "curl -s -H \"Authorization: Bearer $TOKEN\" \"https://api.cloudflare.com/client/v4/zones/ZONE/dns_records?per_page=5000\" > export.json"],
};

export function cloudSheet(s, refresh) {
  const file = h("input", { type: "file", name: "file", accept: ".json,application/json,text/plain", required: true });
  const box = dialog("side", form("sheet entry", async () => {
    const chosen = file.files[0];
    const text = await chosen.text(), body = { export: text };
    if (new Blob([JSON.stringify(body)]).size > LIMIT) throw new Error("This export is larger than 8 MB. Split it up, for example by region.");
    const { message } = await post(`${X(s.target.name)}/cloud`, body);
    box.dismiss();
    toast(message || "Export compared", "good");
    refresh();
  },
    sheetHead("Cloud match", () => box.dismiss()),
    h("p", null, "Finds systems that run at a cloud provider but in none of your accounts, and public ones in your accounts that no scan has seen."),
    s.cloud?.sources?.length ? h("div", { class: "rows" }, s.cloud.sources.map((x) => h("div", { class: "row" }, h("span", { class: "grow cut" }, x.name), h("span", { class: "soft" }, `${plural(x.count, "entry", "entries")}, ${ago(x.at)}`)))) : null,
    h("div", { class: "stack" }, h("h3", null, "1. Run a command that only reads"), h("div", null, Object.entries(COMMANDS).map(([name, [about, command]]) => h("details", { class: "command" }, h("summary", null, name),
      about ? h("p", { class: "soft" }, about) : null, h("pre", { tabindex: 0 }, command), h("button", { type: "button", class: "btn small", onclick: (e) => copy(command, e.currentTarget) }, "Copy"))))),
    h("label", null, h("h3", null, "2. Hand over the file"), file),
    h("p", { class: "soft" }, "We keep only addresses, host names, types, ids, accounts and regions. An export is no permission to scan."),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Compare"))));
}
