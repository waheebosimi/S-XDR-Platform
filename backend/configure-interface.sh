#!/bin/bash
# تحديد interface الشبكة تلقائيًا (إذا لم تعرّف واحدة)

# الواجهات الشائعة بالترتيب
INTERFACES=("eth0" "enp0s3" "enp0s31f6" "wlan0" "wlo1" "en0" "enp3s0")

echo "الواجهات المتاحة:"
ip link show | grep "^[0-9]" | awk '{print "  - " $2}' | sed 's/:$//'

echo ""
echo "اختر الواجهة التي تريد Suricata يستخدمها:"
echo "(مثلاً: eth0, wlan0, enp0s3...)"
echo ""
read -p "أدخل الواجهة: " CHOSEN_INTERFACE

if ! ip link show "$CHOSEN_INTERFACE" &>/dev/null; then
    echo "❌ الواجهة '$CHOSEN_INTERFACE' غير موجودة!"
    exit 1
fi

# تحديث .env
if [ -f ".env" ]; then
    sed -i "s/^NETWORK_INTERFACE=.*/NETWORK_INTERFACE=$CHOSEN_INTERFACE/" .env
else
    cp .env.example .env
    sed -i "s/^NETWORK_INTERFACE=.*/NETWORK_INTERFACE=$CHOSEN_INTERFACE/" .env
fi

echo "✓ تم تعيين الواجهة: $CHOSEN_INTERFACE"
echo ""
echo "الآن يمكنك تشغيل: ./up.sh"
