import {Client} from '@appsec/sdk';
const client=new Client('http://localhost:4180',{token:process.env.APPSEC_SDK_TOKEN});
for(const organization of (await client.organizations()).items){
 for await(const application of client.iterApplications(organization.id)){
  console.log(application.id,application.name);
 }
}
