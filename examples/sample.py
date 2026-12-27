"""Create an intentionally non-portable ZIP without creating those paths on disk."""
from zipfile import ZipFile

with ZipFile("sample.zip", "x") as archive:
    for name in (
        "海报/cover.png", "海报/Cover.png", "海报/cover-2.png",
        "合同/AUX.txt", "合同/报价单?.pdf", "合同/发票.pdf",
        "照片/Café.jpg", "照片/Cafe\u0301.jpg", "照片/雨天.jpg",
        "打样/试印稿. ", "打样/备注.txt", "打样/说明.txt",
    ):
        archive.writestr(name, b'')
