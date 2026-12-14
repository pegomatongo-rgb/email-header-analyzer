// Sample headers for demo purposes. The "phish" sample claims to be from
// paypal.com but was relayed from a VPS that paypal.com's SPF does not
// authorise, so SPF/DMARC should fail against the live DNS records.
const SAMPLES = {
    phish: `Delivered-To: victim@example.org
Received: by 2002:a05:6400:1234:b0:2a1:aaaa:bbbb with SMTP id x12csp123456;
        Mon, 7 Dec 2026 09:14:22 -0800 (PST)
Received: from mx.example.org (mx.example.org [93.184.215.14])
        by mail.example.org (Postfix) with ESMTPS id 4F1A2B3C4D
        for <victim@example.org>; Mon, 7 Dec 2026 17:14:21 +0000 (UTC)
Received: from secure-paypal-verify.com (li82-156.members.linode.com [45.33.32.156])
        by mx.example.org (Postfix) with ESMTP id 9A8B7C6D5E
        for <victim@example.org>; Mon, 7 Dec 2026 17:14:19 +0000 (UTC)
Received: from localhost (localhost [127.0.0.1])
        by secure-paypal-verify.com (Postfix) with SMTP id 11223344
        for <victim@example.org>; Mon, 7 Dec 2026 17:14:17 +0000 (UTC)
Authentication-Results: mx.example.org;
       spf=fail (sender IP is 45.33.32.156) smtp.mailfrom=paypal.com;
       dkim=none;
       dmarc=fail action=reject header.from=paypal.com
Return-Path: <service@paypal.com>
From: "PayPal Security" <service@paypal.com>
Reply-To: account-recovery@secure-paypal-verify.com
To: victim@example.org
Subject: [Action Required] Your account has been limited
Date: Mon, 7 Dec 2026 17:14:16 +0000
Message-ID: <20261207171416.11223344@secure-paypal-verify.com>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8`,

    legit: `Delivered-To: someone@example.org
Received: by 2002:a05:7300:5b0f:b0:12d:aa1:2e3c with SMTP id t15csp2291833dyc;
        Mon, 7 Dec 2026 07:02:11 -0800 (PST)
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.google.com with SMTPS id a640c23a62f3a-a8d2a1b4c3fsor1234567866b.5.2026.12.07.07.02.11
        for <someone@example.org>
        (Google Transport Security);
        Mon, 07 Dec 2026 07:02:11 -0800 (PST)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@gmail.com header.s=20251104 header.b=AbCdEf12;
       spf=pass (google.com: domain of friend@gmail.com designates 209.85.220.41 as permitted sender) smtp.mailfrom=friend@gmail.com;
       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com
Return-Path: <friend@gmail.com>
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=gmail.com; s=20251104; t=1765119731; x=1765724531;
        h=to:subject:message-id:date:from:mime-version:from:to:cc:subject:date:message-id:reply-to;
        bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;
        b=AbCdEf12exampleSignatureValueOnlyForDemo==
From: Friend <friend@gmail.com>
To: someone@example.org
Subject: Lunch on Friday?
Date: Mon, 7 Dec 2026 15:01:58 +0000
Message-ID: <CAexampleMessageId1234567890@mail.gmail.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"`,
};
