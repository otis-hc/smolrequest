use std::net::SocketAddr;

use dnscrypt::{Client, Error, RecordType};

use super::{Addrs, Name, Resolve, Resolving, ResolvingHttps};

/// Names and HTTPS records over `DNSCrypt`, so ECH configs arrive
/// authenticated and encrypted.
#[cfg_attr(docsrs, doc(cfg(feature = "dnscrypt")))]
impl Resolve for Client {
    fn resolve(&self, name: Name) -> Resolving {
        let client = self.clone();
        Box::pin(async move {
            let ips = client.lookup(name.as_str()).await?;
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }

    fn resolve_https(&self, name: Name) -> ResolvingHttps {
        let client = self.clone();
        Box::pin(async move {
            match client.query(name.as_str(), RecordType::HTTPS).await {
                Ok(response) => Ok(response
                    .records()
                    .filter(|r| r.rtype == RecordType::HTTPS)
                    .map(|r| r.rdata.to_vec())
                    .collect()),
                // `localhost`, special-use names and host entries.
                Err(Error::LocalName) => Ok(Vec::new()),
                Err(e) => Err(e.into()),
            }
        })
    }
}
